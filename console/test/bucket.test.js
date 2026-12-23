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

// Real chain record (dev chain, runtime 38): BucketStorage.Buckets value of the suite 95 replay,
// read at finalized block 490 (sequence 1, three holders, one bucket named e2e-published).
test('real chain record: a bucket pointer decodes as the chain shows it', () => {
  const p = decodeBucketPointer(hexToBytes('0x0100000000000000280ba5be9feb6914ac735ec1230269c828d2ba062dd67c9f86b86a69794c9e54909a970e5371c6f129de38548759bbc80ccf433e33da5d51937ef6e0789a78ce112de1279338011b166c6ca82651a95bc0fdd4c6bfe55301b93fc6592267c0bae6071b6e191d855955a81995126b851f44a5fdbbf0893db8f9ce9c274aaa77a73c94edb29f838d55655d792c9fa5ba80a2ea0100000a00000000000000'));
  assert.equal(p.sequence, 1n);
  assert.equal(p.manifestId, '280ba5be9feb6914ac735ec1230269c8');
  assert.equal(p.blobId, '28d2ba062dd67c9f86b86a69794c9e54909a970e5371c6f129de38548759bbc8');
  assert.equal(p.holders.length, 3);
  assert.equal(p.updatedAt, 490);
  assert.equal(p.deposit, 10n);
});
