// What the project's own readers (Control Plane in Go, Agent in Rust with its light client, test tool chainverify)
// say about the chain, compared with the chain's own metadata. readers.mjs <tools dir>
import { execFileSync } from 'child_process';
import { u8aToHex } from '@polkadot/util';
import { decodeAddress } from '@polkadot/util-crypto';
import { connect, PORT, K, W, state, height, until } from './lib.mjs';
import { report } from './check.mjs';
const tools = process.argv[2];
const api = await connect();
const RPC = `http://127.0.0.1:${PORT}`;
const run = (name, ...args) => {
  try {
    return {
      out: execFileSync(`${tools}/${name}`, args.map(String), {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 150000,
      }),
    };
  } catch (e) {
    return {
      out: e.stdout ?? '',
      err: `${e.status}: ${(e.stderr || e.message).trim().split('\n').slice(-3).join(' | ')}`,
    };
  }
};
const hex = (a) => u8aToHex(decodeAddress(a.toString())).slice(2);
const bad = [];
const same = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want))
    bad.push(`${what}: reader ${JSON.stringify(got)}, chain ${JSON.stringify(want)}`);
};
const leases = (await api.query.lease.leases.entries()).map(([k, v]) => [k.args[0].toString(), v.unwrap()]);
// The readers look at the finalized head: it has to reach what was read here.
const now = await height(api);
await until(
  `block ${now} to be final`,
  async () => (await api.rpc.chain.getHeader(await api.rpc.chain.getFinalizedHead())).number.toNumber() >= now,
  30,
);
const accounts = Object.values(K).map((k) => u8aToHex(k.publicKey).slice(2));
const round = state.get().badRounds[0];
// Go
const go = run('chainread', RPC, accounts.join(), leases.map(([i]) => i).join(), round);
if (go.err) bad.push(`Go: ${go.err}`);
else {
  const r = JSON.parse(go.out);
  same('Go version', r.version, `${api.runtimeVersion.specVersion}/${api.runtimeVersion.transactionVersion}`);
  same('Go providers', r.providers, (await api.query.providerRegistry.providers.entries()).length);
  same(
    'Go validators',
    r.validators,
    (await api.query.networkValidator.validators.entries()).filter(([, v]) => v.unwrap().status.type === 'Active')
      .length,
  );
  for (const [i, l] of leases)
    same(`Go lease ${i}`, r.leases[i].slice(0, 2), [l.state.type.toLowerCase(), hex(l.provider)]);
  for (const [n, k] of Object.entries(K)) {
    const a = r.accounts[u8aToHex(k.publicKey).slice(2)];
    same(`Go offer of ${n}`, !!a.offer, (await api.query.resourceMarket.offers(k.address)).isSome);
    same(`Go validator ${n}`, !!a.validator, (await api.query.networkValidator.validators(k.address)).isSome);
  }
  console.log(
    JSON.stringify(
      {
        history: r.history,
        live: r.live,
        p2: r.accounts[u8aToHex(K.p2.publicKey).slice(2)],
        p3: r.accounts[u8aToHex(K.p3.publicKey).slice(2)],
      },
      null,
      1,
    ),
  );
}
// chainverify
for (const [i] of leases) {
  const c = run('chainverify', 'confirmation', '--rpc', RPC, '--lease-id', i);
  const at = (await api.query.scheduling.deployConfirmations(i)).toString();
  if (at === '0' ? !c.out.includes('UNCONFIRMED') : c.err || !new RegExp(`\\b${at}\\b`).test(c.out))
    bad.push(`chainverify confirmation ${i}: ${c.err ?? c.out.trim()}, chain ${at}`);
}
for (const p of ['p1', 'p2', 'p3', 'any']) {
  const c = run('chainverify', 'offer', '--rpc', RPC, '--account', u8aToHex(K[p].publicKey).slice(2));
  const has = (await api.query.resourceMarket.offers(K[p].address)).isSome;
  if (!!c.err === has) bad.push(`chainverify offer ${p}: ${c.err ?? c.out.trim()}`);
}
// Rust
const rust = run('chain_read', `${W}/spec.json`, RPC, ...leases.map(([i]) => i));
console.log(rust.out);
if (rust.err) bad.push(`Rust: ${rust.err}`);
if (/DIFFERS|Err\(/.test(rust.out)) bad.push('Rust: a refused or different line above');
for (const [i, l] of leases)
  if (
    !rust.out.includes(
      `lease ${i} ${l.state.type} ${l.start}..${l.end} provider ${hex(l.provider)} consumer ${hex(l.consumer)}`,
    )
  )
    bad.push(`Rust lease ${i}`);
report('the readers agree with the chain', bad);
process.exit(bad.length ? 1 : 0);
