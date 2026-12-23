import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pinFinalized, withHash } from '../src/finalized-rpc.js';

const HASH = '0x' + 'ab'.repeat(32);

function fakeRequest(log, finalized = HASH) {
  return async (method, params) => {
    log.push({ method, params });
    if (method === 'chain_getFinalizedHead') return finalized;
    return null;
  };
}

test('every state read is sent at the one finalized hash read first', async () => {
  const log = [];
  const rpc = await pinFinalized(fakeRequest(log));
  await rpc('state_getStorage', ['0x01']);
  await rpc('state_getKeysPaged', ['0x02', 50, null]);
  await rpc('state_getRuntimeVersion', []);
  assert.equal(log[0].method, 'chain_getFinalizedHead');
  assert.deepEqual(log.slice(1).map((c) => c.params), [['0x01', HASH], ['0x02', 50, null, HASH], [HASH]]);
});

test('a missing or malformed finalized hash stops the read', async () => {
  await assert.rejects(pinFinalized(async () => null), /hash finalisé invalide/);
  await assert.rejects(pinFinalized(async () => '0x12'), /hash finalisé invalide/);
});

test('a method that is not pinned is refused, not sent at the best block', () => {
  assert.throws(() => withHash('chain_getBlock', [], HASH), /non prise en charge/);
  assert.throws(() => withHash('state_getStorage', [], HASH), /attend une clé/);
  assert.throws(() => withHash('state_getKeysPaged', ['0x01'], HASH), /attend/);
});
