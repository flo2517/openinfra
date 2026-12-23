// Fixtures are the bytes the runtime 38 metadata encodes for these values
// (polkadot.js registry from sdk/metadata/runtime-metadata.hex).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bucketKey, decodeBucketPointer, readBucket } from '../src/bucket.js';
import { hexToBytes } from '../src/scale.js';
import { toHex } from '../src/storage-keys.js';

const OWNER = new Uint8Array(32).fill(0x11);
const BUCKET = new Uint8Array(32).fill(0x22);
// sequence 5 | manifest 16x0x33 | blob 32x0x44 | holders: compact 2, two accounts | updated_at 9 | deposit 500
const POINTER_HEX = '0x' + '0500000000000000' + '33'.repeat(16) + '44'.repeat(32) + '08' + '55'.repeat(32) + '66'.repeat(32)
  + '09000000' + 'f401000000000000';

test('a bucket pointer decodes field by field in the pallet order', () => {
  const p = decodeBucketPointer(hexToBytes(POINTER_HEX));
  assert.equal(p.sequence, 5n);
  assert.equal(p.manifestId, '33'.repeat(16));
  assert.equal(p.blobId, '44'.repeat(32));
  assert.deepEqual(p.holders, ['55'.repeat(32), '66'.repeat(32)]);
  assert.equal(p.updatedAt, 9);
  assert.equal(p.deposit, 500n);
});

test('a pointer with more than three holders, a truncated value, or trailing bytes throws', () => {
  const full = hexToBytes(POINTER_HEX);
  assert.throws(() => decodeBucketPointer(full.subarray(0, full.length - 1)));
  assert.throws(() => decodeBucketPointer(new Uint8Array([...full, 0])));
  const four = '0x' + '0500000000000000' + '33'.repeat(16) + '44'.repeat(32) + '10' + '55'.repeat(32).repeat(4) + '09000000' + 'f401000000000000';
  assert.throws(() => decodeBucketPointer(hexToBytes(four)), /trop de détenteurs/);
});

test('the bucket key has the pallet prefix and two hashed keys', () => {
  const k = bucketKey(OWNER, BUCKET);
  assert.equal(k.length, 32 + (16 + 32) + (16 + 32));
  assert.throws(() => bucketKey(new Uint8Array(31), BUCKET));
});

test('readBucket: null when the chain holds none, the decoded pointer when it does', async () => {
  const key = toHex(bucketKey(OWNER, BUCKET));
  const rpc = async (method, params) => (params[0] === '0x' + key ? POINTER_HEX : null);
  assert.equal(await readBucket(async () => null, OWNER, BUCKET), null);
  assert.equal((await readBucket(rpc, OWNER, BUCKET)).sequence, 5n);
});
