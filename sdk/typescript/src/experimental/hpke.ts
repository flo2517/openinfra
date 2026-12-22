// EXPERIMENTAL: HPKE (RFC 9180) base mode, single-shot, around the X-Wing KEM (xwing.ts). The suite is the one
// Go's hybridkem.Seal and Open use: KEM 0x647a (X-Wing), KDF HKDF-SHA256 (0x0001), AEAD ChaCha20-Poly1305
// (0x0003), no AAD. The info is bound into the key schedule. Envelope = 1120-byte encapsulation || ciphertext
// || 16-byte tag. Node-only (node:crypto). No external audit.
//
// Only the key schedule and the AEAD call are written here; the KEM comes from xwing.ts. The interop with Go
// is checked in both directions: test/hpke.test.ts opens Go's envelopes, and Go opens the TypeScript ones
// (control-plane/internal/hybridkem/hpke_typescript_interop_test.go, sdk/vectors/hpke-interop-typescript.json).

import { createCipheriv, createDecipheriv, createHmac } from "node:crypto";
import { CIPHERTEXT_SIZE, decapsulate, encapsulate, publicKeyFromSeed as xwingPublicKey } from "./xwing.js";

const KEM_ID = 0x647a;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0003;
const TAG_SIZE = 16;
const KEY_SIZE = 32;
const NONCE_SIZE = 12;
const HASH_SIZE = 32;

const SUITE_ID = Buffer.concat([Buffer.from("HPKE"), u16(KEM_ID), u16(KDF_ID), u16(AEAD_ID)]);
const LABEL_PREFIX = Buffer.from("HPKE-v1");

export class HpkeError extends Error {}

function u16(value: number): Buffer {
  const out = Buffer.alloc(2);
  out.writeUInt16BE(value);
  return out;
}

function hmac(key: Uint8Array, data: Uint8Array): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

/** LabeledExtract (RFC 9180 §4): HKDF-Extract over the suite-bound label. An empty salt is HashLen zeros (RFC 5869). */
function labeledExtract(salt: Uint8Array, label: string, ikm: Uint8Array): Buffer {
  const key = salt.length === 0 ? Buffer.alloc(HASH_SIZE) : salt;
  return hmac(key, Buffer.concat([LABEL_PREFIX, SUITE_ID, Buffer.from(label), ikm]));
}

/** LabeledExpand (RFC 9180 §4): HKDF-Expand (RFC 5869) over the length, label and info. */
function labeledExpand(prk: Uint8Array, label: string, info: Uint8Array, length: number): Buffer {
  const labeled = Buffer.concat([u16(length), LABEL_PREFIX, SUITE_ID, Buffer.from(label), info]);
  const blocks: Uint8Array[] = [];
  let previous: Uint8Array = Buffer.alloc(0);
  for (let i = 1; blocks.length * HASH_SIZE < length; i++) {
    previous = hmac(prk, Buffer.concat([previous, labeled, Buffer.from([i])]));
    blocks.push(previous);
  }
  return Buffer.from(Buffer.concat(blocks).subarray(0, length));
}

/** The base-mode key schedule (RFC 9180 §5.1) from the KEM shared secret and the info. */
function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): { key: Buffer; nonce: Buffer } {
  const pskIdHash = labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0));
  const infoHash = labeledExtract(Buffer.alloc(0), "info_hash", info);
  const context = Buffer.concat([Buffer.from([0x00]), pskIdHash, infoHash]); // mode 0: base
  const secret = labeledExtract(sharedSecret, "secret", Buffer.alloc(0)); // psk is empty
  return {
    key: labeledExpand(secret, "key", context, KEY_SIZE),
    nonce: labeledExpand(secret, "base_nonce", context, NONCE_SIZE),
  };
}

/** The public key for a 32-byte seed, as the provider publishes it. */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  return xwingPublicKey(seed);
}

/** An envelope of plaintext to the X-Wing public key, bound to info. */
export function seal(publicKey: Uint8Array, info: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const { ciphertext: enc, sharedSecret } = encapsulate(publicKey);
  const { key, nonce } = keySchedule(Buffer.from(sharedSecret), Buffer.from(info));
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: TAG_SIZE });
  const body = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([Buffer.from(enc), body]);
}

/** The plaintext of an envelope made for the key with this seed, under the same info. */
export function open(seed: Uint8Array, info: Uint8Array, envelope: Uint8Array): Uint8Array {
  if (envelope.length < CIPHERTEXT_SIZE + TAG_SIZE) {
    throw new HpkeError(`the envelope is ${envelope.length} bytes, at least ${CIPHERTEXT_SIZE + TAG_SIZE} expected`);
  }
  const enc = envelope.subarray(0, CIPHERTEXT_SIZE);
  const body = Buffer.from(envelope.subarray(CIPHERTEXT_SIZE));
  let sharedSecret: Uint8Array;
  try {
    sharedSecret = decapsulate(seed, enc);
  } catch {
    throw new HpkeError("the envelope did not open");
  }
  const { key, nonce } = keySchedule(Buffer.from(sharedSecret), Buffer.from(info));
  const decipher = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: TAG_SIZE });
  decipher.setAuthTag(body.subarray(body.length - TAG_SIZE));
  try {
    return Buffer.concat([decipher.update(body.subarray(0, body.length - TAG_SIZE)), decipher.final()]);
  } catch {
    throw new HpkeError("the envelope did not open");
  }
}
