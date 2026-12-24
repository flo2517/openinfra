// The provider and lease decoders against the storage layouts of runtime spec 42.
// test/fixtures/runtime42-layouts.json is exported from sdk/metadata/runtime-metadata.hex
// (the vendored spec 42 metadata) with the polkadot.js metadata decoder: hashers, field
// names and order, types, variant indices and array lengths. These tests fail if a
// decoder drifts from that layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decodeBond, decodeReputation, decodeRewards } from '../src/provider-account.js';
import { decodeLease } from '../src/lease.js';

const layouts = JSON.parse(readFileSync(new URL('./fixtures/runtime42-layouts.json', import.meta.url), 'utf8'));
const item = (name) => layouts.items[name];
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const fieldNames = (value) => value.composite.map((f) => f.name);

test('every provider and lease storage map uses Blake2_128Concat in spec 42', () => {
  for (const name of ['Reputation.ReputationVectors', 'ProviderRegistry.ProviderBonds', 'Rewards.RewardBalances', 'Lease.Leases']) {
    assert.deepEqual(item(name).hashers, ['Blake2_128Concat'], name);
  }
});

test('the reputation vector has six u32 scores in the decoder order', () => {
  const value = item('Reputation.ReputationVectors').value;
  assert.deepEqual(fieldNames(value), ['compute', 'storage', 'network', 'availability', 'reliability', 'global']);
  assert.ok(value.composite.every((f) => f.type === 'U32'));
  const decoded = decodeReputation(cat(u32(1), u32(2), u32(3), u32(4), u32(5), u32(6)));
  assert.deepEqual(Object.keys(decoded), fieldNames(value));
  assert.deepEqual(Object.values(decoded), [1, 2, 3, 4, 5, 6]);
});

test('the bond is a u64 stake and a status variant with the indices the decoder uses', () => {
  const value = item('ProviderRegistry.ProviderBonds').value;
  assert.deepEqual(fieldNames(value), ['stake', 'status']);
  assert.equal(value.composite[0].type, 'U64');
  const variants = value.composite[1].type.variant;
  const active = variants.find((v) => v.name === 'Active');
  const exiting = variants.find((v) => v.name === 'Exiting');
  assert.deepEqual(active.fields, []);
  assert.deepEqual(exiting.fields.map((f) => [f.name, f.type]), [['available_at', 'U32']]);
  assert.equal(decodeBond(cat(u64(9), Uint8Array.of(active.index))).status, 'active');
  assert.deepEqual(decodeBond(cat(u64(9), Uint8Array.of(exiting.index), u32(77))), { stake: 9n, status: 'exiting', availableAt: 77 });
});

test('reward points are a u64 in spec 42', () => {
  assert.equal(item('Rewards.RewardBalances').value, 'U64');
  assert.equal(decodeRewards(u64(42)), 42n);
});

test('the lease value is provider and consumer (32 bytes each), a 32-byte hash, two u32 blocks and a state variant', () => {
  const value = item('Lease.Leases').value;
  assert.deepEqual(fieldNames(value), ['provider', 'consumer', 'resource_hash', 'start', 'end', 'state']);
  assert.equal(value.composite[0].type.composite[0].type.array, 32);
  assert.equal(value.composite[2].type.array, 32);
  assert.equal(value.composite[3].type, 'U32');
  assert.equal(value.composite[4].type, 'U32');
  const states = value.composite[5].type.variant.map((v) => [v.index, v.name]);
  assert.deepEqual(states, [[0, 'Created'], [1, 'Active'], [2, 'Completed'], [3, 'Expired'], [4, 'Disputed']]);
  const bytes = cat(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), new Uint8Array(32), u32(10), u32(90), Uint8Array.of(2));
  assert.deepEqual(
    { start: decodeLease(bytes).start, end: decodeLease(bytes).end, state: decodeLease(bytes).state },
    { start: 10, end: 90, state: 'Completed' },
  );
});
