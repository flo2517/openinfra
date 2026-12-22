// Hashes used by Substrate storage keys, in pure JavaScript with BigInt:
//  - xxh64 (xxHash64), the building block of twox128
//  - blake2b with a variable output length (blake2_128 = blake2b-128)
// Verified against Python's xxhash and hashlib over many input lengths
// (test/hash.test.js uses vectors generated outside this code).

const M64 = (1n << 64n) - 1n;
const rotl64 = (x, r) => ((x << BigInt(r)) | (x >> BigInt(64 - r))) & M64;
const rotr64 = (x, r) => ((x >> BigInt(r)) | (x << BigInt(64 - r))) & M64;

const P1 = 0x9e3779b185ebca87n;
const P2 = 0xc2b2ae3d27d4eb4fn;
const P3 = 0x165667b19e3779f9n;
const P4 = 0x85ebca77c2b2ae63n;
const P5 = 0x27d4eb2f165667c5n;

function read64(bytes, at) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[at + i]);
  return v;
}
function read32(bytes, at) {
  return BigInt((bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0);
}

function xxRound(acc, input) {
  acc = (acc + input * P2) & M64;
  acc = rotl64(acc, 31);
  return (acc * P1) & M64;
}
function xxMergeRound(acc, val) {
  acc ^= xxRound(0n, val);
  return ((acc * P1) + P4) & M64;
}

// xxh64(input, seed) as a BigInt in [0, 2^64).
export function xxh64(bytes, seed = 0n) {
  const len = bytes.length;
  let p = 0;
  let h;
  if (len >= 32) {
    let v1 = (seed + P1 + P2) & M64;
    let v2 = (seed + P2) & M64;
    let v3 = seed & M64;
    let v4 = (seed - P1) & M64;
    while (p + 32 <= len) {
      v1 = xxRound(v1, read64(bytes, p));
      v2 = xxRound(v2, read64(bytes, p + 8));
      v3 = xxRound(v3, read64(bytes, p + 16));
      v4 = xxRound(v4, read64(bytes, p + 24));
      p += 32;
    }
    h = (rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)) & M64;
    h = xxMergeRound(h, v1);
    h = xxMergeRound(h, v2);
    h = xxMergeRound(h, v3);
    h = xxMergeRound(h, v4);
  } else {
    h = (seed + P5) & M64;
  }
  h = (h + BigInt(len)) & M64;
  while (p + 8 <= len) {
    h ^= xxRound(0n, read64(bytes, p));
    h = ((rotl64(h, 27) * P1) + P4) & M64;
    p += 8;
  }
  if (p + 4 <= len) {
    h ^= (read32(bytes, p) * P1) & M64;
    h = ((rotl64(h, 23) * P2) + P3) & M64;
    p += 4;
  }
  while (p < len) {
    h ^= (BigInt(bytes[p]) * P5) & M64;
    h = (rotl64(h, 11) * P1) & M64;
    p += 1;
  }
  h ^= h >> 33n;
  h = (h * P2) & M64;
  h ^= h >> 29n;
  h = (h * P3) & M64;
  h ^= h >> 32n;
  return h;
}

// twox128 as Substrate computes it: xxh64 with seed 0 and seed 1, each as
// 8 little-endian bytes, concatenated.
export function twox128(bytes) {
  const out = new Uint8Array(16);
  for (const [index, seed] of [[0, 0n], [8, 1n]]) {
    const v = xxh64(bytes, seed);
    for (let i = 0; i < 8; i++) out[index + i] = Number((v >> BigInt(8 * i)) & 0xffn);
  }
  return out;
}

const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function blake2bCompress(h, block, t, last) {
  const v = [...h, ...IV];
  v[12] ^= t & M64;
  if (last) v[14] ^= M64;
  const m = [];
  for (let i = 0; i < 16; i++) m.push(read64(block, 8 * i));
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & M64;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & M64;
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & M64;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & M64;
    v[b] = rotr64(v[b] ^ v[c], 63);
  };
  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

// blake2b with no key and `outLength` bytes of output (1..64).
export function blake2b(bytes, outLength) {
  if (!Number.isInteger(outLength) || outLength < 1 || outLength > 64) throw new Error('blake2b: output length must be 1..64');
  const h = [...IV];
  h[0] ^= 0x01010000n ^ BigInt(outLength);
  if (bytes.length === 0) {
    blake2bCompress(h, new Uint8Array(128), 0n, true);
  } else {
    let offset = 0;
    while (offset < bytes.length) {
      const remaining = bytes.length - offset;
      const take = Math.min(128, remaining);
      const block = new Uint8Array(128);
      block.set(bytes.subarray(offset, offset + take));
      offset += take;
      blake2bCompress(h, block, BigInt(offset), offset === bytes.length);
    }
  }
  const out = new Uint8Array(outLength);
  for (let i = 0; i < outLength; i++) {
    out[i] = Number((h[Math.floor(i / 8)] >> BigInt(8 * (i % 8))) & 0xffn);
  }
  return out;
}

// blake2_128 as used by Blake2_128Concat: blake2b with 16-byte output.
export function blake2_128(bytes) {
  return blake2b(bytes, 16);
}
