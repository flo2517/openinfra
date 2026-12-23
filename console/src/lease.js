// Read-only lease detail (ADR-063 §5): provider, consumer, start, end, state and
// the blocks that remain. Storage: Lease::Leases (Blake2_128Concat over a u64 id).
// The remaining count is measured against the finalized head the page already shows,
// and is null until a head has been seen. Pure except for the injected rpc.

import { ScaleReader, hexToBytes } from './scale.js';
import { blake2Concat, toHex } from './storage-keys.js';

export const LEASE_PALLET = 'Lease';
export const LEASE_STATES = Object.freeze(['Created', 'Active', 'Completed', 'Expired', 'Disputed']);

const leaseIdBytes = (leaseId) => {
  if (typeof leaseId !== 'bigint' || leaseId < 0n || leaseId >= 1n << 64n) throw new Error('lease id must be a u64');
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = Number((leaseId >> BigInt(8 * i)) & 0xffn);
  return out;
};

export function leaseKey(leaseId) {
  return blake2Concat(LEASE_PALLET, 'Leases', leaseIdBytes(leaseId));
}

// decodeLease reads Lease { provider, consumer, resource_hash, start, end, state }.
// Block numbers are u32 (the frame_system default in this runtime). A state byte
// outside the enum is refused.
export function decodeLease(bytes) {
  const reader = new ScaleReader(bytes);
  const provider = reader.take(32).slice();
  const consumer = reader.take(32).slice();
  const resourceHash = reader.take(32).slice();
  const start = reader.u32();
  const end = reader.u32();
  const stateIndex = reader.take(1)[0];
  reader.end();
  if (stateIndex >= LEASE_STATES.length) throw new Error(`unknown lease state ${stateIndex}`);
  return {
    provider: toHex(provider),
    consumer: toHex(consumer),
    resourceHash: toHex(resourceHash),
    start,
    end,
    state: LEASE_STATES[stateIndex],
  };
}

// remainingBlocks is end minus the finalized head, floored at 0. Null when the head
// is not known yet, so the page never shows a count it cannot back.
export function remainingBlocks(lease, finalizedNumber) {
  if (finalizedNumber === null || finalizedNumber === undefined) return null;
  return Math.max(0, lease.end - finalizedNumber);
}

// readLease returns the decoded lease, or null when the id is unknown.
export async function readLease(rpc, leaseId) {
  const result = await rpc('state_getStorage', ['0x' + toHex(leaseKey(leaseId))]);
  if (result === null || result === undefined) return null;
  return decodeLease(hexToBytes(result));
}
