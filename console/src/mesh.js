// Read-only view of a private network (ADR-065, pallet Mesh, runtime 38): the slots
// of one tenant network and the membership of each lease in it. Pure except for the
// injected rpc(method, params). Nothing is signed; the page shows what the chain holds.
//
// Layouts follow blockchain/pallets/mesh/src/lib.rs and were checked against the
// runtime 38 metadata (sdk/metadata/runtime-metadata.hex):
//   Networks: (tenant AccountId32, NetworkTag [u8;32]) -> BoundedVec<Option<u64>> (slots)
//   Memberships: lease id u64 -> Membership { consumer, network_tag, slot u8,
//                wg_public_key Option<[u8;32]>, deposit u64 }
// The decoders fail closed: a truncated value, a bad option tag or trailing bytes throw.

import { ScaleReader, hexToBytes } from './scale.js';
import { twox128, blake2_128 } from './hash.js';
import { toHex } from './storage-keys.js';

const encoder = new TextEncoder();
export const MESH = 'Mesh';
export const MAX_SLOTS = 255; // the pallet's MaxNetworkMembers is at most 255 (a slot is a u8)

function prefix(item) {
  const out = new Uint8Array(32);
  out.set(twox128(encoder.encode(MESH)), 0);
  out.set(twox128(encoder.encode(item)), 16);
  return out;
}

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

// blake2_128Concat of raw key bytes: blake2_128(key) ++ key.
function hashedKey(bytes) {
  return concatBytes(blake2_128(bytes), bytes);
}

export function networksKey(tenant, tag) {
  requireLen(tenant, 32, 'compte du locataire');
  requireLen(tag, 32, 'étiquette de réseau');
  return concatBytes(prefix('Networks'), hashedKey(tenant), hashedKey(tag));
}

export function membershipKey(leaseId) {
  const le = new Uint8Array(8);
  let v = BigInt(leaseId);
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new Error('identifiant de bail hors de u64');
  for (let i = 0; i < 8; i++) {
    le[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return concatBytes(prefix('Memberships'), hashedKey(le));
}

// decodeSlots reads BoundedVec<Option<u64>>: compact length, then each slot as an
// Option (0 = free, 1 + u64 = the lease id that holds it).
export function decodeSlots(bytes) {
  const reader = new ScaleReader(bytes);
  const count = reader.compact();
  if (count > MAX_SLOTS) throw new Error('trop de créneaux');
  const slots = [];
  for (let i = 0; i < count; i++) slots.push(readOption(reader, () => reader.u64()));
  reader.end();
  return slots;
}

// decodeMembership reads one Membership. The fields are in the order the pallet declares.
export function decodeMembership(bytes) {
  const reader = new ScaleReader(bytes);
  const membership = {
    consumer: toHex(reader.take(32)),
    networkTag: toHex(reader.take(32)),
    slot: reader.take(1)[0],
    wgPublicKey: readOption(reader, () => toHex(reader.take(32))),
    deposit: reader.u64(),
  };
  reader.end();
  return membership;
}

function readOption(reader, readValue) {
  const tag = reader.take(1)[0];
  if (tag === 0) return null;
  if (tag === 1) return readValue();
  throw new Error('option invalide');
}

// readNetwork reads one tenant network and each lease in its slots. A membership
// whose consumer, tag or slot disagree with the network is reported, never shown as
// part of it.
export async function readNetwork(rpc, tenant, tag) {
  const raw = await rpc('state_getStorage', ['0x' + toHex(networksKey(tenant, tag))]);
  if (raw === null || raw === undefined) return { slots: [], members: [], empty: true };
  const slots = decodeSlots(hexToBytes(raw));
  const members = [];
  for (let i = 0; i < slots.length; i++) {
    const leaseId = slots[i];
    if (leaseId === null) continue;
    const value = await rpc('state_getStorage', ['0x' + toHex(membershipKey(leaseId))]);
    if (value === null || value === undefined) {
      members.push({ slot: i, leaseId, status: 'absent' });
      continue;
    }
    const membership = decodeMembership(hexToBytes(value));
    const consistent = membership.slot === i
      && membership.networkTag === toHex(tag)
      && membership.consumer === toHex(tenant);
    members.push({ slot: i, leaseId, status: consistent ? 'ok' : 'incohérent', membership });
  }
  return { slots, members, empty: false };
}

function requireLen(bytes, n, label) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== n) throw new Error(`${label} : ${n} octets attendus`);
}
