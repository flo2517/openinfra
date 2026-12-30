// Read-only list of the leases one provider hosts (ADR-063 console provider part,
// issue #347). The Lease pallet keys leases by id only, so the list is found by reading
// every key of Lease::Leases at one finalized block and keeping those whose provider
// is this account. Finalized reads only, bounded: past MAX_PAGES pages the list is
// refused rather than shown in part.

import { hexToBytes } from './scale.js';
import { twox128 } from './hash.js';
import { toHex } from './storage-keys.js';
import { decodeLease, LEASE_PALLET } from './lease.js';

const encoder = new TextEncoder();
const PAGE_SIZE = 100;
export const MAX_PAGES = 50; // at most 5000 leases are read for one account

// leasesPrefix is twox128("Lease") ++ twox128("Leases"), the 32-byte map prefix.
export function leasesPrefix() {
  return '0x' + toHex(twox128(encoder.encode(LEASE_PALLET))) + toHex(twox128(encoder.encode('Leases')));
}

// leaseIdFromKey reads the id from a Blake2_128Concat key: the encoded u64 is the last 8 bytes.
export function leaseIdFromKey(keyHex) {
  const bytes = hexToBytes(keyHex);
  if (bytes.length !== 32 + 16 + 8) throw new Error('clé de bail de longueur inattendue');
  let id = 0n;
  for (let i = 7; i >= 0; i--) id = (id << 8n) | BigInt(bytes[bytes.length - 8 + i]);
  return id;
}

// listLeaseKeys returns every key under Lease::Leases, or throws when there are more than MAX_PAGES pages.
export async function listLeaseKeys(rpc) {
  const prefix = leasesPrefix();
  const keys = [];
  let startKey = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const batch = await rpc('state_getKeysPaged', [prefix, PAGE_SIZE, startKey]);
    if (!Array.isArray(batch) || batch.length === 0) return keys;
    keys.push(...batch);
    startKey = batch[batch.length - 1];
    if (batch.length < PAGE_SIZE) return keys;
  }
  throw new Error(`trop de baux pour lire la liste complète (plus de ${MAX_PAGES * PAGE_SIZE})`);
}

// readProviderLeases returns the leases whose provider is the account, by id. An
// empty list means none were found in a complete read.
export async function readProviderLeases(rpc, providerBytes) {
  const want = toHex(providerBytes);
  const keys = await listLeaseKeys(rpc);
  const leases = [];
  for (const key of keys) {
    const raw = await rpc('state_getStorage', [key]);
    if (raw === null || raw === undefined) throw new Error('bail listé sans valeur');
    const lease = decodeLease(hexToBytes(raw));
    if (lease.provider !== want) continue;
    leases.push({ id: leaseIdFromKey(key), ...lease });
  }
  leases.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { leases, scanned: keys.length };
}
