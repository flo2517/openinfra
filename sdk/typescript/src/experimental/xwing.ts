// EXPERIMENTAL, internal: the X-Wing KEM (hybrid X25519 + ML-KEM-768) through @noble/post-quantum 0.6.1,
// pinned exactly in package.json with its integrity hash in package-lock.json. The draft is
// draft-connolly-cfrg-xwing-kem-11 as Go's hybridkem follows it (not final; its test vectors are TODO).
// Go's outputs are the reference: test/xwing.test.ts checks the three spec vectors and 18 altered
// ciphertexts against them. No external audit.
//
// This module is not an entry point. Its only consumer is hpke.ts, and the derandomized encapsulation
// (a caller-chosen seed repeats the shared secret) is deliberately not exported from here.

import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

export const SEED_SIZE = 32;
export const PUBLIC_KEY_SIZE = 1216;
export const CIPHERTEXT_SIZE = 1120;
export const SHARED_SECRET_SIZE = 32;

export class XWingError extends Error {}

function requireLength(bytes: Uint8Array, want: number, what: string): void {
  if (bytes.length !== want) {
    throw new XWingError(`${what} is ${bytes.length} bytes, expected ${want}`);
  }
}

/** The 1216-byte X-Wing public key for a 32-byte seed. */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  requireLength(seed, SEED_SIZE, "the X-Wing seed");
  return ml_kem768_x25519.keygen(seed).publicKey;
}

/** A fresh shared secret and its 1120-byte ciphertext for a public key. Refuses malformed or low-order keys. */
export function encapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  requireLength(publicKey, PUBLIC_KEY_SIZE, "the X-Wing public key");
  try {
    const out = ml_kem768_x25519.encapsulate(publicKey);
    return { ciphertext: out.cipherText, sharedSecret: out.sharedSecret };
  } catch (err) {
    throw new XWingError(`the X-Wing public key is not valid: ${(err as Error).message}`);
  }
}

/** The 32-byte shared secret for a ciphertext, with the seed. Implicit rejection: a foreign ciphertext gives another secret. */
export function decapsulate(seed: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  requireLength(seed, SEED_SIZE, "the X-Wing seed");
  requireLength(ciphertext, CIPHERTEXT_SIZE, "the X-Wing ciphertext");
  try {
    return ml_kem768_x25519.decapsulate(ciphertext, seed);
  } catch (err) {
    throw new XWingError(`the X-Wing ciphertext is not valid: ${(err as Error).message}`);
  }
}
