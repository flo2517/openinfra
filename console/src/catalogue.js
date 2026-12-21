// Read-only catalogue of resource-market offers (ADR-063 §5). Takes an injected
// `rpc(method, params)` so it runs over the light client in the browser and
// over a fake in tests. No signing, no writes.

import { decodeResourceOffer, decodeCapacityCommitment, availableCapacity } from './resource-market.js';
import { offersKey, committedKey, toHex, RESOURCE_MARKET } from './storage-keys.js';
import { twox128 } from './hash.js';
import { hexToBytes } from './scale.js';

const MAX_PAGES = 100; // bounded scan (ADR-063 §4: no unbounded work on untrusted data)
const encoder = new TextEncoder();

async function readValue(rpc, keyBytes) {
  const result = await rpc('state_getStorage', ['0x' + toHex(keyBytes)]);
  return result === null || result === undefined ? null : hexToBytes(result);
}

// readProvider returns one provider's offer, commitment and available capacity.
// A missing offer is null (not an error). A missing commitment reads as zero,
// matching the runtime's ValueQuery.
export async function readProvider(rpc, accountId, bounds) {
  const offerBytes = await readValue(rpc, offersKey(accountId));
  if (offerBytes === null) return null;
  const offer = decodeResourceOffer(offerBytes, bounds);
  const committedBytes = await readValue(rpc, committedKey(accountId));
  const committed = committedBytes === null ? { cpu: 0, ram: 0n, storage: 0n } : decodeCapacityCommitment(committedBytes);
  return { accountId: toHex(accountId), offer, committed, available: availableCapacity(offer, committed) };
}

// listProviders pages through every Offers key under the pallet prefix, then reads
// each provider. Stops after MAX_PAGES; `truncated` says when that happened.
export async function listProviders(rpc, bounds, pageSize = 50) {
  const prefix = '0x' + toHex(prefixOf('Offers'));
  const providers = [];
  let startKey = null;
  let truncated = false;
  for (let page = 0; ; page++) {
    if (page >= MAX_PAGES) {
      truncated = true;
      break;
    }
    const params = [prefix, pageSize, startKey];
    const keys = await rpc('state_getKeysPaged', params);
    if (!Array.isArray(keys) || keys.length === 0) break;
    for (const key of keys) {
      const bytes = hexToBytes(key);
      // Blake2_128Concat keys end with the raw AccountId32.
      const accountId = bytes.slice(bytes.length - 32);
      const entry = await readProvider(rpc, accountId, bounds);
      if (entry) providers.push(entry);
    }
    startKey = keys[keys.length - 1];
    if (keys.length < pageSize) break;
  }
  return { providers, truncated };
}

function prefixOf(item) {
  const out = new Uint8Array(32);
  out.set(twox128(encoder.encode(RESOURCE_MARKET)), 0);
  out.set(twox128(encoder.encode(item)), 16);
  return out;
}
