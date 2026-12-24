import { test } from 'node:test';
import assert from 'node:assert/strict';
import { leasesPrefix, leaseIdFromKey, listLeaseKeys, readProviderLeases } from '../src/provider-leases.js';
import { leaseKey, decodeLease } from '../src/lease.js';
import { toHex } from '../src/storage-keys.js';
import { hexToBytes } from '../src/scale.js';

const bytesOf = (hex) => hexToBytes(hex);
const provider = new Uint8Array(32).fill(0xaa);
const other = new Uint8Array(32).fill(0xbb);
const consumer = new Uint8Array(32).fill(0xcc);
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
function leaseValue(p, state) {
  const out = new Uint8Array(32 + 32 + 32 + 4 + 4 + 1);
  out.set(p, 0); out.set(consumer, 32); out.set(new Uint8Array(32), 64);
  out.set(u32(10), 96); out.set(u32(90), 100); out[104] = state;
  return out;
}
const hex = (b) => '0x' + toHex(b);

test('the lease prefix and the id read back from a real key layout', () => {
  const key = leaseKey(258n);
  assert.equal(key.length, 56);
  assert.equal(leasesPrefix(), hex(key.slice(0, 32)));
  assert.equal(leaseIdFromKey(hex(key)), 258n);
  assert.throws(() => leaseIdFromKey('0x00'));
});

test('a provider sees only its own leases, sorted by id', async () => {
  const entries = new Map([
    [hex(leaseKey(7n)), hex(leaseValue(provider, 1))],
    [hex(leaseKey(3n)), hex(leaseValue(other, 1))],
    [hex(leaseKey(5n)), hex(leaseValue(provider, 2))],
  ]);
  const rpc = async (method, params) => {
    if (method === 'state_getKeysPaged') return params[2] === null ? [...entries.keys()] : [];
    return entries.get(params[0]) ?? null;
  };
  const { leases, scanned } = await readProviderLeases(rpc, provider);
  assert.equal(scanned, 3);
  assert.deepEqual(leases.map((l) => [l.id, l.state]), [[5n, 'Completed'], [7n, 'Active']]);
  assert.equal(leases[0].start, 10);
  assert.equal(leases[0].end, 90);
});

test('a page that is full keeps paging, and an endless list is refused', async () => {
  let calls = 0;
  const rpc = async () => { calls++; return Array.from({ length: 100 }, (_, i) => hex(leaseKey(BigInt(calls * 1000 + i)))); };
  await assert.rejects(listLeaseKeys(rpc), /trop de baux/);
  assert.equal(calls, 50);
});

test('an empty map gives an empty list', async () => {
  const rpc = async () => [];
  assert.deepEqual(await readProviderLeases(rpc, provider), { leases: [], scanned: 0 });
});
