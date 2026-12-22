// xxHash64 and Substrate's twox128, in BigInt arithmetic so it runs in Node and
// in the browser alike. Storage keys are built from twox128 of the pallet and
// item names (the same construction blockchainbridge's twox128 uses).
// Spec: https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md

const MASK = (1n << 64n) - 1n;
const P1 = 0x9e3779b185ebca87n;
const P2 = 0xc2b2ae3d27d4eb4fn;
const P3 = 0x165667b19e3779f9n;
const P4 = 0x85ebca77c2b2ae63n;
const P5 = 0x27d4eb2f165667c5n;

function rotl(x: bigint, r: bigint): bigint {
  return ((x << r) | (x >> (64n - r))) & MASK;
}

function read64(b: Uint8Array, at: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[at + i]);
  return v;
}

function read32(b: Uint8Array, at: number): bigint {
  return BigInt(b[at]) | (BigInt(b[at + 1]) << 8n) | (BigInt(b[at + 2]) << 16n) | (BigInt(b[at + 3]) << 24n);
}

function round(acc: bigint, input: bigint): bigint {
  acc = (acc + input * P2) & MASK;
  return (rotl(acc, 31n) * P1) & MASK;
}

function mergeRound(acc: bigint, val: bigint): bigint {
  acc ^= round(0n, val);
  return ((acc * P1) + P4) & MASK;
}

/** xxHash64 of `input` with `seed`, as an unsigned 64-bit integer. */
export function xxh64(input: Uint8Array, seed: bigint = 0n): bigint {
  const len = input.length;
  let p = 0;
  let h: bigint;
  if (len >= 32) {
    let v1 = (seed + P1 + P2) & MASK;
    let v2 = (seed + P2) & MASK;
    let v3 = seed & MASK;
    let v4 = (seed - P1) & MASK;
    while (p + 32 <= len) {
      v1 = round(v1, read64(input, p));
      v2 = round(v2, read64(input, p + 8));
      v3 = round(v3, read64(input, p + 16));
      v4 = round(v4, read64(input, p + 24));
      p += 32;
    }
    h = (rotl(v1, 1n) + rotl(v2, 7n) + rotl(v3, 12n) + rotl(v4, 18n)) & MASK;
    h = mergeRound(h, v1);
    h = mergeRound(h, v2);
    h = mergeRound(h, v3);
    h = mergeRound(h, v4);
  } else {
    h = (seed + P5) & MASK;
  }
  h = (h + BigInt(len)) & MASK;
  while (p + 8 <= len) {
    h ^= round(0n, read64(input, p));
    h = ((rotl(h, 27n) * P1) + P4) & MASK;
    p += 8;
  }
  if (p + 4 <= len) {
    h ^= (read32(input, p) * P1) & MASK;
    h = ((rotl(h, 23n) * P2) + P3) & MASK;
    p += 4;
  }
  while (p < len) {
    h ^= (BigInt(input[p]) * P5) & MASK;
    h = (rotl(h, 11n) * P1) & MASK;
    p += 1;
  }
  h ^= h >> 33n;
  h = (h * P2) & MASK;
  h ^= h >> 29n;
  h = (h * P3) & MASK;
  h ^= h >> 32n;
  return h;
}

function le64(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = Number((v >> BigInt(8 * i)) & 0xffn);
  return out;
}

/** twox128: xxHash64 with seed 0 then seed 1, each as 8 little-endian bytes. */
export function twox128(input: Uint8Array): Uint8Array {
  const out = new Uint8Array(16);
  out.set(le64(xxh64(input, 0n)), 0);
  out.set(le64(xxh64(input, 1n)), 8);
  return out;
}
