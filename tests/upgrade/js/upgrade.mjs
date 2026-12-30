// upgrade.mjs <wasm> <directory of the from-version's networkvalidator> : one governed upgrade, then
// the checks of the block that runs the migrations. Steps are the operator's own commands.
import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { blake2AsHex } from '@polkadot/util-crypto';
import { connect, PORT, K, W, send, state, log, until, find } from './lib.mjs';
import { dump, readable, money, burned, itemNames, nameKey, report } from './check.mjs';
import { spec } from './actions.mjs';
import { prepare } from './life.mjs';
const [wasm, tools] = process.argv.slice(2);
let api = await connect();
const from = spec(api);
// Calls whose arguments a version changes. A proposal that carries one, opened before, can't be read after: it must be
// executed or expired first.
const CHANGED = { 45: ['networkValidator.resolveDispute'] };
async function refuseUnreadableProposals() {
  const to = Number(path.basename(wasm, '.wasm'));
  const changed = Object.entries(CHANGED).flatMap(([v, calls]) => (from < v && v <= to ? calls : []));
  for (const [key, value] of await api.query.governance.proposals.entries()) {
    const call = api.createType('Call', value.unwrap().call.toU8a(true));
    if (changed.includes(`${call.section}.${call.method}`))
      throw new Error(`proposal ${key.args[0]} (${call.section}.${call.method}) can't be read under version ${to}: end it first`);
  }
}
const tool = (who, ...args) =>
  execFileSync(`${tools}/networkvalidator`, args, {
    env: {
      ...process.env,
      SUBSTRATE_RPC_URL: `http://127.0.0.1:${PORT}`,
      VALIDATOR_SIGNER_KEY_FILE: `${W}/keys/${who}.pem`,
    },
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
const retry = async (what, fn, s = 200) =>
  until(
    what,
    async () => {
      try {
        return fn() || true;
      } catch (e) {
        retry.last = (e.stderr || e.message).trim().split('\n').at(-1);
        return false;
      }
    },
    s,
  ).catch((e) => {
    throw new Error(`${e.message}: ${retry.last}`);
  });
try {
  await refuseUnreadableProposals();
  await prepare[Number(path.basename(wasm, '.wasm'))]?.(api);
  // A proposal nobody finishes: the upgrade makes it outdated.
  const left = find(
    await send(api, K.g4, api.tx.governance.propose(api.tx.escrow.setPaused(false))),
    'governance',
    'Proposed',
  ).data[0].toNumber();
  const out = tool('g1', 'propose-upgrade', wasm);
  const id = /proposal (\d+) opened/.exec(out)[1];
  log(`version ${from}: proposal ${id} for ${wasm}`);
  for (const g of ['g1', 'g2', 'g3']) await retry(`${g} votes`, () => tool(g, 'approve-upgrade', id, wasm), 60);
  await retry('the execution', () => tool('g4', 'execute-upgrade', id, wasm));
  log('  authorized');
  await retry('the new code', () => tool('any', 'apply-upgrade', wasm), 60);
  log('  applied');
  const want = blake2AsHex(fs.readFileSync(wasm));
  const head = await until(
    'the code to change',
    async () => {
      const h = await api.rpc.chain.getFinalizedHead();
      const c = await api._rpcCore.provider.send('state_getStorage', ['0x3a636f6465', h.toHex()]);
      return blake2AsHex(c) === want ? h : null;
    },
    120,
  );
  let n = (await api.rpc.chain.getHeader(head)).number.toNumber();
  while (
    blake2AsHex(
      await api._rpcCore.provider.send('state_getStorage', [
        '0x3a636f6465',
        (await api.rpc.chain.getBlockHash(n - 1)).toHex(),
      ]),
    ) === want
  )
    n--;
  await until(
    'the block after it to be final',
    async () => (await api.rpc.chain.getHeader(await api.rpc.chain.getFinalizedHead())).number.toNumber() >= n + 3,
  );
  await api.disconnect();
  api = await connect(); // the new version's own metadata
  log(
    `version ${spec(api)}/${api.runtimeVersion.transactionVersion}: code in block ${n}, migrations in block ${n + 1}`,
  );
  const hash = async (b) => (await api.rpc.chain.getBlockHash(b)).toHex();
  const [before, after] = [await dump(api, await hash(n)), await dump(api, await hash(n + 1))];
  const items = itemNames(api);
  const every = new Set([
    'System.Number',
    'System.ParentHash',
    'System.Digest',
    'System.Events',
    'System.EventCount',
    'System.BlockHash',
    'System.BlockWeight',
    'System.LastRuntimeUpgrade',
    'Timestamp.Now',
    'Aura.CurrentSlot',
    'NetworkValidator.RoundSeed',
    'NetworkValidator.RoundValidators',
    ':extrinsic_index',
    'TransactionPayment.NextFeeMultiplier',
  ]);
  const changed = {};
  for (const k of new Set([...before.keys(), ...after.keys()]))
    if (before.get(k) !== after.get(k)) {
      const name = nameKey(items, k);
      const how = !after.has(k) ? 'removed' : !before.has(k) ? 'added' : 'changed';
      if (!every.has(name)) changed[`${name} ${how}`] = (changed[`${name} ${how}`] ?? 0) + 1;
    }
  log('  the migrations changed:', JSON.stringify(changed));
  const xts = (await api.rpc.chain.getBlock(await hash(n + 1))).block.extrinsics.length;
  log(`  block ${n + 1} holds ${xts} extrinsic(s)`);
  const r = await readable(api, after);
  report(`all ${after.size} stored values read back under version ${spec(api)}`, r.bad);
  const m0 = await money(await api, await hash(n)),
    m1 = await money(api, await hash(n + 1));
  report('money before and after', [...m0.bad, ...m1.bad]);
  report(
    'every balance is unchanged by the migrations',
    Object.keys({ ...m0.accounts, ...m1.accounts }).filter((w) => String(m0.accounts[w]) !== String(m1.accounts[w])),
  );
  const start = state.get().ledger ?? { block: 0, issue: '1000000' };
  const gone = await burned(api, start.block, n + 1);
  report(
    `issue ${start.issue} - ${gone} burned since block ${start.block} = ${m1.issue}`,
    BigInt(start.issue) - gone === m1.issue ? [] : ['the sums differ'],
  );
  // A migration that ran is not run by the next block.
  const next = await dump(api, await hash(n + 2));
  report(
    'storage versions stay',
    [...next]
      .filter(([k, v]) => nameKey(items, k).endsWith('.StorageVersion') && after.get(k) !== v)
      .map(([k]) => nameKey(items, k)),
  );
  const versions = Object.fromEntries(
    [...after]
      .filter(([k]) => nameKey(items, k).endsWith('.StorageVersion'))
      .map(([k, v]) => [nameKey(items, k).split('.')[0], v]),
  );
  log(
    '  storage versions:',
    JSON.stringify(Object.fromEntries(Object.entries(versions).filter(([, v]) => v !== '0x0000'))),
  );
  // Finality, on every validator.
  const f0 = n + 1;
  for (let i = 0; i < 4; i++) {
    const a = await connect(PORT + i);
    await until(
      `node ${i} to finalize 5 blocks past the migrations`,
      async () => (await a.rpc.chain.getHeader(await a.rpc.chain.getFinalizedHead())).number.toNumber() >= f0 + 5,
      90,
    );
    if ((await a.rpc.chain.getBlockHash(f0)).toHex() !== (await hash(f0)))
      throw new Error(`node ${i} is on another chain`);
    await a.disconnect();
  }
  log('  right: the four validators finalize the same chain');
  state.put({
    ledger: { block: n + 1, issue: m1.issue.toString() },
    left: { ...state.get().left, [from]: left },
    upgrades: { ...state.get().upgrades, [spec(api)]: { block: n, changed } },
  });
  log(`UPGRADED to ${spec(api)}`);
  process.exit(0);
} catch (e) {
  log('FAIL', e.message);
  process.exit(1);
}
