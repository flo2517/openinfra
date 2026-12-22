// Expected keys were computed in Python (xxhash + hashlib), not by this code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { offersKey, committedKey, toHex } from '../src/storage-keys.js';

const ACCOUNT = Uint8Array.from({ length: 32 }, (_, i) => i + 1);

test('Offers key for a known account matches the reference', () => {
  assert.equal(
    toHex(offersKey(ACCOUNT)),
    '9f3cd574e058ea0205141fac4ed78ed68827c3d097bfea6950fab80a5998885b2dccd599abfe1920a1cff8a7358231430102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20',
  );
});

test('Committed uses its own item prefix under the same pallet prefix', () => {
  const offers = toHex(offersKey(ACCOUNT));
  const committed = toHex(committedKey(ACCOUNT));
  assert.equal(committed.slice(0, 32), offers.slice(0, 32)); // same pallet
  assert.equal(committed.slice(32, 64), '16dc686690f584c83d292f4737d866d9'); // twox128("Committed")
  assert.notEqual(committed.slice(32, 64), offers.slice(32, 64));
});

test('refuses an account id that is not 32 bytes', () => {
  assert.throws(() => offersKey(new Uint8Array(31)), /32 bytes/);
  assert.throws(() => committedKey([1, 2, 3]), /32 bytes/);
});
