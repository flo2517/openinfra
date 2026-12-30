import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  accountBytes, bondKey, reputationKey, rewardsKey, decodeBond, decodeReputation, decodeRewards, readProviderAccount,
} from '../src/provider-account.js';

const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const account = 'ab'.repeat(32);

test('a bond reads its stake and an active status', () => {
  assert.deepEqual(decodeBond(cat(u64(1000), Uint8Array.of(0))), { stake: 1000n, status: 'active', availableAt: null });
});

test('an exiting bond reads when the stake is available again', () => {
  assert.deepEqual(decodeBond(cat(u64(5), Uint8Array.of(1), u32(900))), { stake: 5n, status: 'exiting', availableAt: 900 });
});

test('an unknown bond status, a truncated bond and trailing bytes are refused', () => {
  assert.throws(() => decodeBond(cat(u64(1), Uint8Array.of(2))), /statut/);
  assert.throws(() => decodeBond(cat(u64(1))));
  assert.throws(() => decodeBond(cat(u64(1), Uint8Array.of(0), Uint8Array.of(9))));
});

test('a reputation vector reads its six scores in field order', () => {
  const v = decodeReputation(cat(u32(1), u32(2), u32(3), u32(4), u32(5), u32(6)));
  assert.deepEqual(v, { compute: 1, storage: 2, network: 3, availability: 4, reliability: 5, global: 6 });
  assert.throws(() => decodeReputation(cat(u32(1), u32(2))));
});

test('reward points read as a u64 and nothing else', () => {
  assert.equal(decodeRewards(u64(42)), 42n);
  assert.throws(() => decodeRewards(Uint8Array.of(1, 2, 3)));
});

test('the account is 32 bytes of hex, and the keys differ by pallet', () => {
  assert.equal(accountBytes('0x' + account).length, 32);
  assert.throws(() => accountBytes('abcd'));
  const bytes = accountBytes(account);
  assert.notEqual(bondKey(bytes), reputationKey(bytes));
  assert.notEqual(reputationKey(bytes), rewardsKey(bytes));
  assert.match(bondKey(bytes), /^0x[0-9a-f]+$/);
});

test('a missing record is null, and present records are decoded', async () => {
  const bytes = accountBytes(account);
  const stored = {
    [bondKey(bytes)]: '0x' + [...cat(u64(7), Uint8Array.of(0))].map((b) => b.toString(16).padStart(2, '0')).join(''),
  };
  const rpc = async (method, [key]) => (method === 'state_getStorage' ? (stored[key] ?? null) : null);
  const got = await readProviderAccount(rpc, bytes);
  assert.deepEqual(got, { bond: { stake: 7n, status: 'active', availableAt: null }, reputation: null, rewards: null });
});
