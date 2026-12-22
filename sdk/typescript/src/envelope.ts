// The envelope signature for PutEnvelope (ADR-045 Amendment 1). The digest
// and wire shape match control-plane/internal/envelopesig byte for byte.

import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { concat, u64le } from "./bytes.js";

/** Domain prefix; the trailing NUL is part of the domain. */
export const DOMAIN_PREFIX = "openinfra-envelope-signature-v1\0";
/** Wire scheme tag for Ed25519 (walletlogin.SchemeEd25519). */
export const SCHEME_ED25519 = 0;

// PKCS#8 wrapper for a raw 32-byte Ed25519 seed.
const PKCS8_ED25519_PREFIX = Uint8Array.from(
  Buffer.from("302e020100300506032b657004220420", "hex"),
);

function sha256(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const part of parts) {
    h.update(part);
  }
  return new Uint8Array(h.digest());
}

/** sha256(DOMAIN_PREFIX || genesis || lease_id (u64 LE) || sha256(envelope)). */
export function envelopeDigest(genesis: Uint8Array, leaseId: bigint, envelope: Uint8Array): Uint8Array {
  if (genesis.length !== 32) {
    throw new RangeError("genesis hash must be 32 bytes");
  }
  return sha256(new TextEncoder().encode(DOMAIN_PREFIX), genesis, u64le("lease id", leaseId), sha256(envelope));
}

function privateKeyFromSeed(seed: Uint8Array) {
  if (seed.length !== 32) {
    throw new RangeError("the wallet seed must be exactly 32 bytes (Ed25519)");
  }
  return createPrivateKey({ key: Buffer.from(concat(PKCS8_ED25519_PREFIX, seed)), format: "der", type: "pkcs8" });
}

/** The 32-byte Ed25519 public key (the tenant's account) for a seed. */
export function publicKeyFromSeed(seed: Uint8Array): Uint8Array {
  const spki = createPublicKey(privateKeyFromSeed(seed)).export({ format: "der", type: "spki" });
  return new Uint8Array(spki.subarray(spki.length - 32));
}

/** The wire signature: scheme tag ++ 64-byte Ed25519 signature. */
export function signEnvelope(seed: Uint8Array, genesis: Uint8Array, leaseId: bigint, envelope: Uint8Array): Uint8Array {
  const digest = envelopeDigest(genesis, leaseId, envelope);
  const signature = sign(null, digest, privateKeyFromSeed(seed));
  return concat(Uint8Array.of(SCHEME_ED25519), new Uint8Array(signature));
}

/** An Ed25519 signature over an arbitrary message (the extrinsic's signing payload). */
export function signMessage(seed: Uint8Array, message: Uint8Array): Uint8Array {
  return new Uint8Array(sign(null, message, privateKeyFromSeed(seed)));
}
