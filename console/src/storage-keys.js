// Full storage keys for StorageMap items (Substrate's Blake2_128Concat hasher):
//   twox128(pallet) ++ twox128(item) ++ blake2_128(key) ++ key
// Pure: no network, no DOM, no key material.

import { twox128, blake2_128 } from './hash.js';

const encoder = new TextEncoder();

// The pallet's runtime name is `ResourceMarket` (blockchain/runtime/src/lib.rs).
// Item names are the storage identifiers in pallets/resource-market/src/lib.rs.
export const RESOURCE_MARKET = 'ResourceMarket';

// accountId is the 32-byte AccountId32 of the provider or tenant.
export function blake2Concat(pallet, item, keyBytes) {
  const prefix = new Uint8Array(32);
  prefix.set(twox128(encoder.encode(pallet)), 0);
  prefix.set(twox128(encoder.encode(item)), 16);
  const hashed = blake2_128(keyBytes);
  const out = new Uint8Array(32 + hashed.length + keyBytes.length);
  out.set(prefix, 0);
  out.set(hashed, 32);
  out.set(keyBytes, 32 + hashed.length);
  return out;
}

export function offersKey(accountId) {
  requireAccountId(accountId);
  return blake2Concat(RESOURCE_MARKET, 'Offers', accountId);
}

export function committedKey(accountId) {
  requireAccountId(accountId);
  return blake2Concat(RESOURCE_MARKET, 'Committed', accountId);
}

function requireAccountId(accountId) {
  if (!(accountId instanceof Uint8Array) || accountId.length !== 32) {
    throw new Error('AccountId32 must be 32 bytes');
  }
}

export function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}
