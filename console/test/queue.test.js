// Fixtures: the bytes the runtime 38 metadata encodes for these values
// (polkadot.js registry from sdk/metadata/runtime-metadata.hex).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeQueueRecord, queueKey, readQueue } from '../src/queue.js';
import { hexToBytes } from '../src/scale.js';
import { toHex } from '../src/storage-keys.js';

const OWNER = new Uint8Array(32).fill(0x11);
const QID = new Uint8Array(32).fill(0x22);
const RECORD_HEX = '0x' + '77'.repeat(32) + '03000000' + '01';

test('a queue record decodes in the pallet order', () => {
  assert.deepEqual(decodeQueueRecord(hexToBytes(RECORD_HEX)), { commitment: '77'.repeat(32), version: 3, retired: true });
});

test('a bool other than 0 or 1, a truncated record, and trailing bytes all throw', () => {
  assert.throws(() => decodeQueueRecord(hexToBytes('0x' + '77'.repeat(32) + '03000000' + '02')));
  const full = hexToBytes(RECORD_HEX);
  assert.throws(() => decodeQueueRecord(full.subarray(0, full.length - 1)));
  assert.throws(() => decodeQueueRecord(new Uint8Array([...full, 0])));
});

test('the queue key has the pallet prefix and two hashed keys', () => {
  assert.equal(queueKey(OWNER, QID).length, 32 + (16 + 32) + (16 + 32));
  assert.throws(() => queueKey(new Uint8Array(31), QID));
});

test('readQueue: null when none, the decoded record when present', async () => {
  const key = '0x' + toHex(queueKey(OWNER, QID));
  const rpc = async (method, params) => (params[0] === key ? RECORD_HEX : null);
  assert.equal(await readQueue(async () => null, OWNER, QID), null);
  assert.equal((await readQueue(rpc, OWNER, QID)).version, 3);
});
