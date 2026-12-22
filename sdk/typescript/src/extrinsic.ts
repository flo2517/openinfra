// The signed extrinsic for the tenant's calls (ADR-046 §1: a mortal era anchored
// at the finalized head). Browser-safe: the signature itself is made by
// signMessage in the Node entry point, and this module takes it as input.
// Mirrors control-plane/pkg/tenantclient SigningPayload and BuildSignedExtrinsic.

import { blake2b256 } from "./blake2b.js";
import { checkedBigInt, concat, u32le } from "./bytes.js";
import { compact } from "./scale.js";

/** The extrinsic format version the runtime accepts (client.go RuntimeExtrinsicVersion). */
export const RUNTIME_EXTRINSIC_VERSION = 4;
const MORTAL_ERA_PERIOD = 64n;

export interface RuntimeVersion {
  specVersion: number;
  transactionVersion: number;
}

export interface EraAnchor {
  /** The finalized block number the era is anchored at. */
  number: bigint;
  /** That block's hash, 32 bytes. */
  hash: Uint8Array;
}

/** The two-byte mortal era (period 64), with the phase of the anchor. */
export function encodeMortalEra(anchorNumber: bigint): Uint8Array {
  checkedBigInt("anchor block number", anchorNumber, 0n, (1n << 32n) - 1n);
  const phase = anchorNumber % MORTAL_ERA_PERIOD;
  // trailing_zeros(64) - 1 = 5, clamped to [1, 15] as the Go encoder does.
  const low = 5n;
  const encoded = low | (phase << 4n);
  return Uint8Array.of(Number(encoded & 0xffn), Number(encoded >> 8n));
}

function mortalExtra(nonce: bigint, anchor: EraAnchor): Uint8Array {
  return concat(encodeMortalEra(anchor.number), compact(nonce), compact(0n));
}

/** The bytes the signature covers: call ++ extra ++ spec ++ tx ++ genesis ++ anchor hash,
 *  blake2b-256 above 256 bytes. */
export function signingPayload(
  call: Uint8Array,
  nonce: bigint,
  version: RuntimeVersion,
  genesis: Uint8Array,
  anchor: EraAnchor,
): Uint8Array {
  if (genesis.length !== 32 || anchor.hash.length !== 32) {
    throw new RangeError("genesis and anchor hashes must be 32 bytes");
  }
  const payload = concat(
    call,
    mortalExtra(nonce, anchor),
    u32le("specVersion", version.specVersion),
    u32le("transactionVersion", version.transactionVersion),
    genesis,
    anchor.hash,
  );
  return payload.length > 256 ? blake2b256(payload) : payload;
}

/** The signed extrinsic: compact length ++ version ++ signer ++ signature ++ extra ++ call. */
export function buildSignedExtrinsic(
  account: Uint8Array,
  call: Uint8Array,
  nonce: bigint,
  signature: Uint8Array,
  anchor: EraAnchor,
): Uint8Array {
  if (account.length !== 32) {
    throw new RangeError("the account is a 32-byte public key");
  }
  const body = concat(
    Uint8Array.of(0x80 | RUNTIME_EXTRINSIC_VERSION, 0),
    account,
    Uint8Array.of(0),
    signature,
    mortalExtra(nonce, anchor),
    call,
  );
  return concat(compact(BigInt(body.length)), body);
}
