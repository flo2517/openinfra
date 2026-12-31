// Read-only view of a queue record (ADR-060, pallet QueueRegistry, runtime 38): the
// commitment an owner published for one queue, its version and whether it is retired.
// A record exists until its owner removes the retired queue (runtime 50).
// Nothing is signed. Pure except for the injected rpc(method, params).
//
// Layouts follow blockchain/pallets/queue-registry/src/lib.rs and the runtime 38
// metadata (sdk/metadata/runtime-metadata.hex), checked with the polkadot.js registry:
//   Queues: (owner AccountId32, queue id hash [u8;32]) -> QueueRecord
//   QueueRecord { commitment [u8;32], version u32, retired bool }
// The bool must be 0 or 1; anything else, truncation or trailing bytes throws.

import { ScaleReader, hexToBytes } from './scale.js';
import { twox128, blake2_128, blake2b } from './hash.js';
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

// queue_id_hash = blake2b-256("openinfra/queue-id/v1" || owner || u32 LE length || queue_id),
// the same value tenantctl prints as queue_id_hash (control-plane/pkg/tenantclient). The page
// takes the raw queue id the owner gave tenantctl and derives the storage key from it here.
const QUEUE_ID_DOMAIN = new TextEncoder().encode('openinfra/queue-id/v1');

export function queueIdHashOf(owner, rawQueueId) {
  if (owner.length !== 32) throw new Error('le compte doit faire 32 octets');
  if (rawQueueId.length < 1 || rawQueueId.length > 64) throw new Error('identifiant de file : 1 à 64 octets');
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, rawQueueId.length, true);
  const input = new Uint8Array(QUEUE_ID_DOMAIN.length + 32 + 4 + rawQueueId.length);
  input.set(QUEUE_ID_DOMAIN, 0);
  input.set(owner, QUEUE_ID_DOMAIN.length);
  input.set(length, QUEUE_ID_DOMAIN.length + 32);
  input.set(rawQueueId, QUEUE_ID_DOMAIN.length + 36);
  return blake2b(input, 32);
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
