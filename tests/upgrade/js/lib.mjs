import { ApiPromise, WsProvider, Keyring } from '@polkadot/api';
import fs from 'fs';
export const W = process.env.WORK;
export const PORT = Number(process.env.RPC || 19950);
export const keyring = new Keyring({ type: 'ed25519', ss58Format: 42 });
const seed = (n) => fs.readFileSync(`${W}/keys/${n}.pem`, 'utf8').split('\n')[1];
export const key = (n) => keyring.addFromSeed(Buffer.from(seed(n), 'base64').subarray(-32), { name: n });
export const names = ['sudo', 'g1', 'g2', 'g3', 'g4', 'p1', 'p1b', 'p2', 'p3', 't1', 't2', 't2b', 'gw', 'any'];
export const K = Object.fromEntries(names.map((n) => [n, key(n)]));
export async function connect(port = PORT) {
  const provider = new WsProvider(`ws://127.0.0.1:${port}`);
  const none = { extrinsic: {}, payload: {} };
  return ApiPromise.create({
    provider,
    noInitWarn: true,
    signedExtensions: {
      AuthorizeCall: none,
      CheckMortalEra: { extrinsic: { era: 'ExtrinsicEra' }, payload: { blockHash: 'Hash' } },
      CheckRetiredKey: none,
      WeightReclaim: none,
    },
  });
}
export const now = () => new Date().toISOString().slice(11, 19);
export const log = (...a) => console.log(`[${now()}]`, ...a);
export const errorName = (api, e) => {
  if (e.isModule) {
    const m = api.registry.findMetaError(e.asModule);
    return `${m.section}.${m.name}`;
  }
  return e.toString();
};
// Sends and waits for the block that holds it; throws on any dispatch error unless `expect` names it.
export async function send(api, who, tx, { expect } = {}) {
  const label = `${tx.method.section}.${tx.method.method}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label}: not included in 90 s`)), 90000);
    tx.signAndSend(who, { era: 64, nonce: -1 }, (r) => {
      if (r.isError) {
        clearTimeout(timer);
        reject(new Error(`${label}: ${r.status}`));
      }
      if (!r.status.isInBlock) return;
      clearTimeout(timer);
      const got = r.dispatchError ? errorName(api, r.dispatchError) : null;
      if (got !== (expect ?? null))
        return reject(new Error(`${label} by ${who.meta.name}: ${got ?? 'accepted'}, expected ${expect ?? 'success'}`));
      log(`  ${label} by ${who.meta.name}: ${got ? `refused as expected (${got})` : 'ok'}`);
      resolve({ block: r.status.asInBlock.toHex(), events: r.events.map((e) => e.event) });
    }).catch((e) => {
      clearTimeout(timer);
      reject(new Error(`${label} by ${who.meta.name}: ${e.message}`));
    });
  });
}
export const find = (res, section, method) => res.events.find((e) => e.section === section && e.method === method);
export const height = async (api) => (await api.rpc.chain.getHeader()).number.toNumber();
export async function until(what, fn, seconds = 300) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 1500));
  }
}
export const state = {
  get: () => (fs.existsSync(`${W}/state.json`) ? JSON.parse(fs.readFileSync(`${W}/state.json`)) : {}),
  put: (o) => fs.writeFileSync(`${W}/state.json`, JSON.stringify({ ...state.get(), ...o }, null, 1)),
};
