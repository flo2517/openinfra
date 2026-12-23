// A fake RPC serves the storage the reader asks for. The offer bytes are the
// golden vector from resource-market.test.js, and the keys are the reference keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readProvider, listProviders } from '../src/catalogue.js';
import { offersKey, committedKey, toHex } from '../src/storage-keys.js';
import { hexToBytes } from '../src/scale.js';

const BOUNDS = { maxCapabilitiesLen: 16, maxZoneLen: 8, maxGpuClassLen: 8 };
const OFFER_HEX = '040000001000000000000000f4010000000000000801020c65753101021061313030';
const COMMIT_HEX = '0100000004000000000000006400000000000000';
const ACCOUNT = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

function fakeRpc(storage, keysPages = null) {
  const calls = [];
  const rpc = async (method, params) => {
    calls.push(method);
    if (method === 'state_getStorage') return storage.get(params[0]) ?? null;
    if (method === 'state_getKeysPaged') {
      const page = keysPages ? keysPages.shift() : [];
      return page ?? [];
    }
    throw new Error('unexpected ' + method);
  };
  return { rpc, calls };
}

test('reads one provider with commitment and available capacity', async () => {
  const storage = new Map([
    ['0x' + toHex(offersKey(ACCOUNT)), '0x' + OFFER_HEX],
    ['0x' + toHex(committedKey(ACCOUNT)), '0x' + COMMIT_HEX],
  ]);
  const { rpc } = fakeRpc(storage);
  const entry = await readProvider(rpc, ACCOUNT, BOUNDS);
  assert.equal(entry.offer.cpu, 4);
  assert.deepEqual(entry.available, { cpu: 3, ram: 12n, storage: 400n });
});

test('a missing offer is null, and a missing commitment reads as zero', async () => {
  const { rpc } = fakeRpc(new Map([['0x' + toHex(offersKey(ACCOUNT)), '0x' + OFFER_HEX]]));
  const entry = await readProvider(rpc, ACCOUNT, BOUNDS);
  assert.deepEqual(entry.committed, { cpu: 0, ram: 0n, storage: 0n });
  assert.equal(await readProvider(fakeRpc(new Map()).rpc, ACCOUNT, BOUNDS), null);
});

test('lists providers by paging keys and takes the account from each key tail', async () => {
  const storage = new Map([['0x' + toHex(offersKey(ACCOUNT)), '0x' + OFFER_HEX]]);
  const keyHex = '0x' + toHex(offersKey(ACCOUNT));
  // page 1 returns one full page (size 1), page 2 is empty, so the loop stops.
  const { rpc } = fakeRpc(storage, [[keyHex], []]);
  const result = await listProviders(rpc, BOUNDS, 1);
  assert.equal(result.providers.length, 1);
  assert.equal(result.providers[0].accountId, toHex(ACCOUNT));
  assert.equal(result.truncated, false);
});

test('stops and reports truncation after the page cap', async () => {
  const storage = new Map();
  const keyHex = '0x' + toHex(offersKey(ACCOUNT));
  const pages = Array.from({ length: 150 }, () => [keyHex]);
  const { rpc } = fakeRpc(storage, pages);
  const result = await listProviders(rpc, BOUNDS, 1);
  assert.equal(result.truncated, true);
});
