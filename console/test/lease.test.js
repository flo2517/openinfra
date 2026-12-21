// Golden key and value from an independent Python encoding (xxhash, hashlib, struct).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { leaseKey, decodeLease, remainingBlocks, readLease } from '../src/lease.js';
import { hexToBytes } from '../src/scale.js';

const KEY_LEASE_7 = '96e99f6c003931fd28eed767a8a918c7dcacfdc7cf2aee764aab63f7cc97dc25a5e47192376d46472707aad6430c235b0700000000000000';
const VALUE_LEASE_7 = '01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303030364000000fa00000001';

test('the lease key matches the reference', () => {
  assert.equal(Buffer.from(leaseKey(7n)).toString('hex'), KEY_LEASE_7);
});

test('a golden lease decodes to its fields', () => {
  const lease = decodeLease(hexToBytes(VALUE_LEASE_7));
  assert.equal(lease.provider, '01'.repeat(32));
  assert.equal(lease.consumer, '02'.repeat(32));
  assert.equal(lease.start, 100);
  assert.equal(lease.end, 250);
  assert.equal(lease.state, 'Active');
});

test('an unknown state byte is refused, and so is trailing data', () => {
  assert.throws(() => decodeLease(hexToBytes(VALUE_LEASE_7.slice(0, -2) + '09')), /unknown lease state/);
  assert.throws(() => decodeLease(hexToBytes(VALUE_LEASE_7 + '00')), /trailing/);
});

test('remaining blocks are measured against the finalized head, floored at zero', () => {
  const lease = { end: 250 };
  assert.equal(remainingBlocks(lease, 200), 50);
  assert.equal(remainingBlocks(lease, 300), 0);
  assert.equal(remainingBlocks(lease, null), null);
});

test('readLease returns null for an unknown id and the decoded lease otherwise', async () => {
  const rpc = async (method, params) => (params[0] === '0x' + KEY_LEASE_7 ? '0x' + VALUE_LEASE_7 : null);
  assert.equal((await readLease(rpc, 8n)), null);
  assert.equal((await readLease(rpc, 7n)).state, 'Active');
});

test('a lease id outside u64 is refused', () => {
  assert.throws(() => leaseKey(-1n), /u64/);
  assert.throws(() => leaseKey(1n << 64n), /u64/);
});
