// Read-only view of a tenant's bucket pointer (ADR-066/068, pallet BucketStorage,
// runtime 38): where a manifest is held and by whom. Nothing is signed; the page
// shows what the chain holds. Pure except for the injected rpc(method, params).
//
// Layouts follow blockchain/pallets/storage/src/lib.rs (BucketPointer) and the runtime
// 38 metadata (sdk/metadata/runtime-metadata.hex), checked with the polkadot.js type
// registry built from it:
//   Buckets: (owner AccountId32, bucket key [u8;32]) -> BucketPointer
//   BucketPointer { sequence u64, manifest_id [u8;16], blob_id [u8;32],
//                   holders BoundedVec<AccountId32, 3>, updated_at u32, deposit u64 }
// Fail closed: a truncated value, too many holders, or trailing bytes throw, and the
// page then says the shape is unknown instead of showing a partial record.

import { ScaleReader, hexToBytes } from './scale.js';
import { twox128, blake2_128 } from './hash.js';
import { toHex } from './storage-keys.js';

const encoder = new TextEncoder();
export const BUCKET_STORAGE = 'BucketStorage';
export const MAX_HOLDERS = 3; // pallet-storage MAX_HOLDERS

function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function hashedKey(bytes) {
  return concatBytes(blake2_128(bytes), bytes);
}

function requireLen(bytes, n, label) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== n) throw new Error(`${label} : ${n} octets attendus`);
}

export function bucketKey(owner, bucket) {
  requireLen(owner, 32, 'compte du propriétaire');
  requireLen(bucket, 32, 'clé du bucket');
  const prefix = new Uint8Array(32);
  prefix.set(twox128(encoder.encode(BUCKET_STORAGE)), 0);
  prefix.set(twox128(encoder.encode('Buckets')), 16);
  return concatBytes(prefix, hashedKey(owner), hashedKey(bucket));
}

// decodeBucketPointer reads one BucketPointer in the pallet's field order.
export function decodeBucketPointer(bytes) {
  const reader = new ScaleReader(bytes);
  const sequence = reader.u64();
  const manifestId = toHex(reader.take(16));
  const blobId = toHex(reader.take(32));
  const holderCount = reader.compact();
  if (holderCount > MAX_HOLDERS) throw new Error('trop de détenteurs');
  const holders = [];
  for (let i = 0; i < holderCount; i++) holders.push(toHex(reader.take(32)));
  const updatedAt = reader.u32();
  const deposit = reader.u64();
  reader.end();
  return { sequence, manifestId, blobId, holders, updatedAt, deposit };
}

// readBucket returns the pointer for one bucket, or null when the chain has none.
export async function readBucket(rpc, owner, bucket) {
  const raw = await rpc('state_getStorage', ['0x' + toHex(bucketKey(owner, bucket))]);
  if (raw === null || raw === undefined) return null;
  return decodeBucketPointer(hexToBytes(raw));
}
