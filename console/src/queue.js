// Read-only view of a queue record (ADR-060, pallet QueueRegistry, runtime 38): the
// commitment an owner published for one queue, its version and whether it is retired.
// Nothing is signed. Pure except for the injected rpc(method, params).
//
// Layouts follow blockchain/pallets/queue-registry/src/lib.rs and the runtime 38
// metadata (sdk/metadata/runtime-metadata.hex), checked with the polkadot.js registry:
//   Queues: (owner AccountId32, queue id hash [u8;32]) -> QueueRecord
//   QueueRecord { commitment [u8;32], version u32, retired bool }
// The bool must be 0 or 1; anything else, truncation or trailing bytes throws.

import { ScaleReader, hexToBytes } from './scale.js';
import { twox128, blake2_128 } from './hash.js';
import { toHex } from './storage-keys.js';

const encoder = new TextEncoder();
export const QUEUE_REGISTRY = 'QueueRegistry';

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

function requireLen(bytes, n, label) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== n) throw new Error(`${label} : ${n} octets attendus`);
}

export function queueKey(owner, queueIdHash) {
  requireLen(owner, 32, 'compte du propriétaire');
  requireLen(queueIdHash, 32, 'identifiant de file');
  const prefix = new Uint8Array(32);
  prefix.set(twox128(encoder.encode(QUEUE_REGISTRY)), 0);
  prefix.set(twox128(encoder.encode('Queues')), 16);
  return concatBytes(prefix, blake2_128(owner), owner, blake2_128(queueIdHash), queueIdHash);
}

// decodeQueueRecord reads one QueueRecord in the pallet's field order.
export function decodeQueueRecord(bytes) {
  const reader = new ScaleReader(bytes);
  const commitment = toHex(reader.take(32));
  const version = reader.u32();
  const retired = reader.bool();
  reader.end();
  return { commitment, version, retired };
}

// readQueue returns the record for one queue, or null when the chain has none.
export async function readQueue(rpc, owner, queueIdHash) {
  const raw = await rpc('state_getStorage', ['0x' + toHex(queueKey(owner, queueIdHash))]);
  if (raw === null || raw === undefined) return null;
  return decodeQueueRecord(hexToBytes(raw));
}
