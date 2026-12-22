// Vectors come from Python's xxhash and hashlib (test/fixtures/hash-vectors.json),
// not from this code. Substrate's twox128("System") is a known published value.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { xxh64, twox128, blake2_128, blake2b } from '../src/hash.js';
import { hexToBytes } from '../src/scale.js';

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, 'fixtures', 'hash-vectors.json'), 'utf8'));

test('xxh64 matches the reference for every length, both seeds', () => {
  for (const v of vectors) {
    const bytes = hexToBytes(v.hex);
    assert.equal(xxh64(bytes, 0n).toString(16).padStart(16, "0"), v.xxh64_0, `seed 0, length ${bytes.length}`);
    assert.equal(xxh64(bytes, 1n).toString(16).padStart(16, "0"), v.xxh64_1, `seed 1, length ${bytes.length}`);
  }
});

test('blake2b matches the reference for 16 and 64 byte outputs', () => {
  for (const v of vectors) {
    const bytes = hexToBytes(v.hex);
    assert.equal(Buffer.from(blake2_128(bytes)).toString('hex'), v.b2_16, `16, length ${bytes.length}`);
    assert.equal(Buffer.from(blake2b(bytes, 64)).toString('hex'), v.b2_64, `64, length ${bytes.length}`);
  }
});

test('twox128("System") matches the published Substrate value', () => {
  assert.equal(Buffer.from(twox128(new TextEncoder().encode('System'))).toString('hex'), '26aa394eea5630e07c48ae0c9558cef7');
});

test('refuses an out-of-range blake2b output length', () => {
  assert.throws(() => blake2b(new Uint8Array(0), 0), /1\.\.64/);
  assert.throws(() => blake2b(new Uint8Array(0), 65), /1\.\.64/);
});
