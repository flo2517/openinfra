// Fixtures: the bytes the runtime 38 metadata encodes for these values
// (polkadot.js registry from sdk/metadata/runtime-metadata.hex).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeQueueRecord, queueIdHashOf, queueKey, readQueue } from '../src/queue.js';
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

// Real chain record (dev chain, runtime 38): QueueRegistry.Queues value of a queue created with
// tenantctl queue create, read by state_getStorage from the finalized head.
test('real chain record: a queue record decodes as the chain shows it', () => {
  const q = decodeQueueRecord(hexToBytes('0x5e4eb516fc749c283bc771d8ec320c53e6c5e27441921ca6b6ca48dbfeb142920100000000'));
  assert.equal(q.commitment, '5e4eb516fc749c283bc771d8ec320c53e6c5e27441921ca6b6ca48dbfeb14292');
  assert.equal(q.version, 1);
  assert.equal(q.retired, false);
});

// The hash the page derives from a raw queue id is the one tenantctl queue create prints
// (queue_id_hash), for a queue created on the dev chain.
test('a raw queue id gives the queue_id_hash tenantctl prints', () => {
  const owner = hexToBytes('0x531e90f34b7a4f938ad7287aa0d5de4126a62459683a4621fae99587c5f4caff');
  const rawId = hexToBytes('0x65c9b4cfd23f48af65d415e667a1dc85b199624dbaed11cc623da2b63fab5312');
  const hash = Buffer.from(queueIdHashOf(owner, rawId)).toString('hex');
  assert.equal(hash, '665750fbfe666947d2d23bacb41bf47cbd6160afff67859c1dcf18f2f23cddbd');
});

test('a raw queue id of the wrong size is refused before any read', () => {
  const owner = new Uint8Array(32);
  assert.throws(() => queueIdHashOf(owner, new Uint8Array(0)));
  assert.throws(() => queueIdHashOf(owner, new Uint8Array(65)));
  assert.throws(() => queueIdHashOf(new Uint8Array(31), new Uint8Array(32)));
});
