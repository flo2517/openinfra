// A node that starts from nothing (net.sh fresh, RPC 9 above the first) replays every upgrade and ends on the same chain.
import { connect, PORT, state, log, until } from './lib.mjs';
import { report } from './check.mjs';
const old = await connect();
const start = Date.now();
const target = (await old.rpc.chain.getHeader(await old.rpc.chain.getFinalizedHead())).number.toNumber();
// Plain requests: the API library waits for ever on a node whose runtime changes while it connects.
const ask = async (method, ...params) => {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const headers = { 'content-type': 'application/json' };
  const answer = await fetch(`http://127.0.0.1:${PORT + 9}`, { method: 'POST', headers, body });
  return (await answer.json()).result;
};
await until(
  `the new node to finalize block ${target}`,
  async () => {
    try {
      return Number((await ask('chain_getHeader', await ask('chain_getFinalizedHead'))).number) >= target;
    } catch {
      return false; // it is still starting
    }
  },
  600,
);
log(`  the new node finalized ${target} blocks in ${Math.round((Date.now() - start) / 1000)} s`);
const fresh = await connect(PORT + 9);
const bad = [];
const at = [1, target, ...Object.values(state.get().upgrades).flatMap((u) => [u.block, u.block + 1])];
for (const n of at) {
  const [a, b] = await Promise.all(
    [old, fresh].map(async (api) => (await api.rpc.chain.getHeader(await api.rpc.chain.getBlockHash(n))).toHex()),
  );
  if (a !== b) bad.push(`block ${n}`);
}
const v = await Promise.all([old, fresh].map((api) => api.rpc.state.getRuntimeVersion()));
if (v[0].specVersion.toNumber() !== v[1].specVersion.toNumber()) bad.push('version');
report(`a new node has the same blocks and state at ${at.join(', ')}, version ${v[1].specVersion}`, bad);
process.exit(0);
