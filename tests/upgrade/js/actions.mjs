// What the people of the chain do, one call or a few at a time.
import { blake2AsHex, decodeAddress } from '@polkadot/util-crypto';
import { u8aToHex, u8aConcat, stringToU8a, bnToU8a } from '@polkadot/util';
import { K, names, send, find, state, log, until, height, errorName } from './lib.mjs';

export const be = (v, n) => bnToU8a(BigInt(v), { bitLength: n * 8, isLe: false });
export const lp = (s) => u8aConcat(be(s.length, 4), stringToU8a(s));
export const h = (s) => blake2AsHex(s, 256);

// Every step runs once (state.json remembers it), so a stopped run goes on where it was.
export async function step(name, fn) {
  const done = state.get().done ?? {};
  if (done[name]) return;
  log(`> ${name}`);
  await fn();
  state.put({ done: { ...state.get().done, [name]: true } });
}
export const spec = (api) => api.runtimeVersion.specVersion.toNumber();
export const chainSecs = async (api) => Math.floor((await api.query.timestamp.now()).toNumber() / 1000);

// ADR-029: the statement names its chain from version 40 on.
export function statement(api, signer, s) {
  const v3 = spec(api) >= 40;
  const bytes = u8aConcat(
    stringToU8a(v3 ? 'openinfra-metering-v3\0' : 'openinfra-metering-v2\0'),
    v3 ? api.genesisHash.toU8a() : new Uint8Array(),
    lp(s.workloadId),
    lp(String(s.leaseId)),
    be(s.sequence, 8),
    be(s.periodStart, 8),
    be(s.periodEnd, 8),
    be(1, 4),
    be(s.cpuCoreSeconds, 8),
    be(s.ramMbSeconds, 8),
    be(0, 8),
    be(0, 8),
    be(0, 8),
    be(0, 8),
    new Uint8Array([s.finalStatement ? 1 : 0]),
  );
  return {
    ...s,
    meteringSchemaVersion: 1,
    storageGbSeconds: 0,
    networkEgressMb: 0,
    networkIngressMb: 0,
    gpuSeconds: 0,
    signature: signer.sign(bytes),
  };
}
// The provider's statement of everything used since the escrow was funded.
export async function usage(api, name, signer, finalStatement, by = signer) {
  const id = state.get().leases[name];
  const terms = (await api.query.escrow.escrowTerms(id)).unwrap();
  const escrow = (await api.query.escrow.escrows(id)).unwrap();
  const end = await chainSecs(api);
  const used = Math.max(0, end - Number(terms.fundedAtSecs));
  const s = statement(api, signer, {
    workloadId: name,
    leaseId: id,
    sequence: escrow.lastEvidenceSequence.toNumber() + 1,
    periodStart: escrow.lastPeriodEnd.toNumber() || end - 1,
    periodEnd: end,
    cpuCoreSeconds: used,
    ramMbSeconds: 0,
    finalStatement,
  });
  return { id, s, tx: finalStatement ? api.tx.escrow.completeAndPayout(id, s) : api.tx.escrow.streamSettle(id, s), by };
}
export async function govern(api, label, tx) {
  const res = await send(api, K.g1, api.tx.governance.propose(tx));
  const id = find(res, 'governance', 'Proposed').data[0].toNumber();
  log(`  proposal ${id}: ${label}`);
  await Promise.all([K.g1, K.g2, K.g3].map((g) => send(api, g, api.tx.governance.vote(id, true))));
  return id;
}
export async function execute(api, id) {
  const p = (await api.query.governance.proposals(id)).unwrap();
  const at = p.status.asApproved.executableAt.toNumber();
  await until(`the delay of proposal ${id}`, async () => (await height(api)) >= at);
  // Only an upper bound of the call's weight: the chain charges the real one.
  const res = await send(api, K.any, api.tx.governance.execute(id, { refTime: 300_000_000_000, proofSize: 1_000_000 }));
  const done = find(res, 'governance', 'Executed');
  if (!done || done.data.result?.isErr)
    throw new Error(`proposal ${id}: ${done ? errorName(api, done.data.result.asErr) : 'not executed'}`);
  return res;
}
export async function rotate(api, who, next) {
  const deadline = (await height(api)) + 300;
  const nonce = await api.query.keys.rotations(who.address);
  const acting =
    (await api.query.keys.currentKey(who.address)).unwrapOr?.(null) ?? api.createType('AccountId32', who.address);
  const msg = u8aConcat(
    stringToU8a('openinfra/key-rotation/v1'),
    api.genesisHash.toU8a(),
    who.addressRaw,
    acting.toU8a(),
    next.addressRaw,
    nonce.toU8a(),
    bnToU8a(deadline, { bitLength: 32 }),
  );
  await send(api, who, api.tx.keys.rotate(next.address, deadline, { Ed25519: next.sign(msg) }));
}
export const as = (api, identity, tx) => api.tx.keys.actAs(identity.address, tx);
export const REQ = { cpuMillicores: 1000, ramMb: 1024, storageGb: 10, gpuCount: 0 };
export const scheduleCall = (api, name, { gpu = 0, delivery = [], duration = 200000 } = {}) =>
  api.tx.scheduling.scheduleWorkload(
    h(name),
    1,
    { ...REQ, gpuCount: gpu },
    { requiredZone: '', minReputationBps: 0, requiresVm: false },
    duration,
    1,
    delivery,
  );
export async function schedule(api, tenant, name, { wrap = (x) => x, by = tenant, ...order } = {}) {
  if (state.get().leases?.[name]) return;
  const res = await send(api, by, wrap(scheduleCall(api, name, order)));
  const ev = find(res, 'scheduling', 'WorkloadScheduled').data;
  state.put({
    leases: { ...state.get().leases, [name]: ev.leaseId.toString() },
    providers: { ...state.get().providers, [name]: ev.provider.toString() },
  });
}
export const nameOf = (address) => names.find((n) => u8aToHex(K[n].publicKey) === u8aToHex(decodeAddress(address)));
export const providerOf = (name) => {
  const n = nameOf(state.get().providers[name]);
  return K[n];
};
export const deploy = async (api, name) => {
  const p = providerOf(name);
  const id = state.get().leases[name];
  await send(api, p, api.tx.lease.activateLease(id));
  await send(api, p, api.tx.scheduling.confirmDeployedByProvider(id));
};
export const fund = (api, tenant, name, max, price = 1) =>
  send(
    api,
    tenant,
    api.tx.escrow.fundEscrow(
      state.get().leases[name],
      state.get().providers[name],
      max,
      { cpuCoreSecond: price, ramMbSecond: 0, storageGbSecond: 0, networkMb: 0 },
      1,
      { cpuMillicores: 1000, ramMb: 1024, storageGb: 10, networkMbPerSecond: 0 },
    ),
  );
export const round = async (api) => Math.floor((await height(api)) / 100);
export const DIM = 'Availability';
export const evidence = async (api, provider, r, dim, score) => {
  const have = (await api.query.networkValidator.evidence(provider.address, r, dim)).map((e) =>
    u8aToHex(e.validator.toU8a()),
  );
  await Promise.all(
    [K.g1, K.g2, K.g3, K.g4].map((g, i) =>
      have.includes(u8aToHex(g.publicKey))
        ? null
        : send(
            api,
            g,
            api.tx.networkValidator.submitEvidence(
              provider.address,
              r,
              dim,
              score + i,
              10,
              h(`${provider.address}${r}${dim}${i}`),
            ),
          ),
    ),
  );
};

// The key an account signs with today, and the call it signs.
export const PRESENT = { p1: 'p1b', t2: 't2b' };
export const signer = (n) => K[PRESENT[n] ?? n];
export const act = (api, n, tx, opt) =>
  PRESENT[n] ? send(api, signer(n), as(api, K[n], tx), opt) : send(api, K[n], tx, opt);
export const id = (n) => state.get().leases[n];
export const leaseState = async (api, n) =>
  (await api.query.lease.leases(n in state.get().leases ? id(n) : n)).unwrap().state.toString();
export const settle = async (api, n, final, opt = {}) => {
  const u = await usage(api, n, signer(providerName(n)), final);
  return send(api, K.any, opt.break ? opt.break(u) : u.tx, opt);
};
export const providerName = (n) => nameOf(state.get().providers[n]);
export const equal = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want))
    throw new Error(`${what}: ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
  log(`  right: ${what} = ${JSON.stringify(got)}`);
};
export const free = async (api, n) => (await api.query.system.account(K[n].address)).data.free.toNumber();
export const bond = async (api, n) =>
  (await api.query.providerRegistry.providerBonds(K[n].address)).unwrap().stake.toNumber();
