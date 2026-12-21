// EXPERIMENTAL: X-Wing (hybrid X25519 + ML-KEM-768) through @noble/post-quantum 0.6.1, pinned
// exactly in package.json and package-lock.json (integrity recorded). The library has no
// external audit (its own self-audit only), and the X-Wing draft has no final test vectors.
// Go's hybridkem package is the reference; this module is checked against the same spec vectors
// and the same altered-ciphertext outputs (test/xwing.test.ts).
//
// This entry point is NOT part of the browser-safe entry (src/browser.ts never imports it), and
// it is not exported from the package root. Import it as "@openinfra/tenant-sdk/experimental/xwing".

import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";

/** The 1216-byte X-Wing encapsulation key derived from a 32-byte seed. */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  return ml_kem768_x25519.keygen(seed).publicKey;
}

/** Derandomized encapsulation (the draft's test path): the encapsulation seed is 64 bytes. */
export function encapsulateWithSeed(publicKey: Uint8Array, eseed: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const out = ml_kem768_x25519.encapsulate(publicKey, eseed);
  return { ciphertext: out.cipherText, sharedSecret: out.sharedSecret };
}

/** Random encapsulation to a public key. */
export function encapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  const out = ml_kem768_x25519.encapsulate(publicKey);
  return { ciphertext: out.cipherText, sharedSecret: out.sharedSecret };
}

/** The 32-byte shared secret for a 1120-byte ciphertext, decapsulated with the seed. */
export function decapsulate(seed: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return ml_kem768_x25519.decapsulate(ciphertext, seed);
}
