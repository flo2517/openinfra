// What must hold at any block, whatever the version.
import { u8aToHex, hexToU8a } from '@polkadot/util';
import { xxhashAsHex } from '@polkadot/util-crypto';
import { log } from './lib.mjs';

export async function dump(api, at) {
  const out = new Map();
  let from;
  for (;;) {
    const keys = await api._rpcCore.provider.send('state_getKeysPaged', ['0x', 500, from, at]);
    if (!keys.length) break;
    const [{ changes }] = await api._rpcCore.provider.send('state_queryStorageAt', [keys, at]);
    for (const [k, v] of changes) out.set(k, v);
    from = keys.at(-1);
    if (keys.length < 500) break;
  }
  return out;
}
const itemsOf = (api) => {
  const m = new Map();
  for (const p of api.runtimeMetadata.asLatest.pallets)
    if (p.storage.isSome) {
      const s = p.storage.unwrap();
      const pre = xxhashAsHex(s.prefix.toString(), 128);
      m.set(pre + xxhashAsHex(':__STORAGE_VERSION__:', 128).slice(2), {
        name: `${p.name}.StorageVersion`,
        type: 'u16',
      });
      for (const i of s.items)
        m.set(pre + xxhashAsHex(i.name.toString(), 128).slice(2), {
          name: `${p.name}.${i.name}`,
          type: api.registry.createLookupType(i.type.isMap ? i.type.asMap.value : i.type.asPlain),
        });
    }
  return m;
};
export const nameKey = (items, k) =>
  items.get(k.slice(0, 66))?.name ??
  (k.length % 2 === 0 && k.startsWith('0x3a') ? Buffer.from(k.slice(2), 'hex').toString() : k);
export const itemNames = itemsOf;

// Every stored value reads back as the type the running version declares, byte for byte.
export async function readable(api, state) {
  const items = itemsOf(api);
  const bad = [];
  const count = {};
  for (const [k, v] of state) {
    if (k.startsWith('0x3a')) continue; // :code and the like
    const item = items.get(k.slice(0, 66));
    if (!item) {
      bad.push(`${k.slice(0, 80)} belongs to no item of this version`);
      continue;
    }
    count[item.name] = (count[item.name] ?? 0) + 1;
    try {
      const raw = api.registry.createType(item.type, hexToU8a(v)).toU8a();
      if (u8aToHex(raw) !== v) bad.push(`${item.name}: ${v.slice(0, 60)} reads back as ${u8aToHex(raw).slice(0, 60)}`);
    } catch (e) {
      bad.push(`${item.name}: ${e.message.slice(0, 200)}`);
    }
  }
  return { bad, count };
}
// The issue equals what the accounts hold, and what is reserved on each account equals what the records say.
export async function money(api, at) {
  const a = await api.at(at);
  const n = (x) => BigInt(x.toString().replaceAll(',', ''));
  const bad = [];
  const owed = {};
  const add = (who, x) => {
    const k = who.toString();
    owed[k] = (owed[k] ?? 0n) + n(x);
  };
  for (const [k, v] of await a.query.networkValidator.validators.entries()) add(k.args[0], v.unwrap().stake);
  for (const [k, v] of await a.query.providerRegistry.providerBonds.entries()) add(k.args[0], v.unwrap().stake);
  for (const [, v] of await a.query.networkValidator.openDisputes.entries()) add(v.unwrap().disputer, v.unwrap().bond);
  for (const [k, v] of await a.query.escrow.escrows.entries()) {
    const e = v.unwrap();
    const settled = e.settledAt.isSome;
    if (!settled) add(e.payer, n(e.maxCharge) - n(e.cumulativeCharged));
    const h = await a.query.escrow.payoutHolds(k.args[0]);
    if (h.isSome) {
      add(e.payer, h.unwrap().older.amount);
      if (h.unwrap().newer.isSome) add(e.payer, h.unwrap().newer.unwrap().amount);
    }
  }
  const holds = {};
  for (const [k, v] of await a.query.balances.holds.entries())
    for (const h of v) {
      add(k.args[0], h.amount);
      const r = `${h.id.type}.${h.id.value.type ?? h.id.value}`;
      holds[r] = (holds[r] ?? 0n) + n(h.amount);
    }
  let sum = 0n;
  const accounts = {};
  for (const [k, v] of await a.query.system.account.entries()) {
    const who = k.args[0].toString();
    const f = n(v.data.free),
      r = n(v.data.reserved);
    sum += f + r;
    accounts[who] = [f, r];
    if (r !== (owed[who] ?? 0n)) bad.push(`${who}: ${r} reserved, the records say ${owed[who] ?? 0n}`);
    delete owed[who];
  }
  for (const [w, x] of Object.entries(owed)) if (x) bad.push(`${w}: records say ${x} reserved, there is no account`);
  const issue = n(await a.query.balances.totalIssuance());
  if (issue !== sum) bad.push(`issue ${issue}, accounts hold ${sum}`);
  const count = async (p, i) => (await a.query[p][i].entries()).length;
  const expect = {
    'Gateway.GatewayBond': 100 * (await count('gateway', 'gateways')),
    'BucketStorage.BucketDeposit': 10 * (await count('bucketStorage', 'buckets')),
    'Epoch.EpochDeposit': 10 * (await count('epoch', 'epochs')),
    'Mesh.MeshMembership': 10 * (await count('mesh', 'memberships')),
    'ProviderRegistry.EncryptionKeyDeposit': 10 * (await count('providerRegistry', 'encryptionKeys')),
    'Escrow.DisputeDeposit': 10 * (await count('escrow', 'disputes')),
  };
  let sched = 0n;
  for (const [, v] of await a.query.scheduling.schedulingDeposits.entries()) sched += n(v.unwrap?.() ?? v);
  expect['Scheduling.SchedulingDeposit'] = sched;
  if (a.query.providerSlashing.appealDeposits) {
    let c = 0n;
    for (const [, v] of await a.query.providerSlashing.appealDeposits.entries()) c += n(v.unwrap());
    expect['ProviderSlashing.AppealDeposit'] = c;
  }
  if (a.query.queueRegistry.queueDeposits)
    expect['QueueRegistry.QueueRecord'] = 10 * (await count('queueRegistry', 'queueDeposits'));
  if (a.query.bucketStorage.commitments) {
    let c = 0n;
    for (const [, v] of await a.query.bucketStorage.commitments.entries())
      c += n(v.unwrap().deposit) + n(v.unwrap().endDeposit);
    for (const [, v] of await a.query.bucketStorage.spans.entries()) c += n(v.unwrap().deposit);
    for (const [, v] of await a.query.bucketStorage.proposals.entries())
      c += n(v.unwrap().deposit.record) + 2n * n(v.unwrap().deposit.span);
    expect['BucketStorage.CommitmentDeposit'] = c;
  }
  for (const r of Object.keys(holds)) if (!(r in expect)) bad.push(`${r}: ${holds[r]} held, nobody checks it`);
  for (const [r, x] of Object.entries(expect))
    if (BigInt(x) !== (holds[r] ?? 0n)) bad.push(`${r}: ${holds[r] ?? 0n} held, the records say ${x}`);
  return { bad, issue, accounts, holds };
}
// The burned units between two blocks, from the events, against the change of the issue.
export async function burned(api, fromN, toN) {
  let sum = 0n;
  for (let b = fromN + 1; b <= toN; b++) {
    const a = await api.at(await api.rpc.chain.getBlockHash(b));
    for (const { event: e } of await a.query.system.events()) {
      if (e.section === 'balances' && ['BurnedDebt', 'Burned', 'BurnedHeld', 'Slashed'].includes(e.method))
        sum += BigInt((e.data.amount ?? e.data.at(-1)).toString());
    }
  }
  return sum;
}
export function report(what, bad) {
  if (bad.length) {
    for (const b of bad.slice(0, 20)) log(`  WRONG ${what}: ${b}`);
    throw new Error(`${what}: ${bad.length} wrong`);
  }
  log(`  right: ${what}`);
}
