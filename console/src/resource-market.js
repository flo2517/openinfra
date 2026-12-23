// Decoders for pallet-resource-market storage values (ADR-038 §4, ADR-063 §5).
// Layouts follow blockchain/pallets/resource-market/src/lib.rs. Pure functions:
// no network, no DOM, no key material.
//
// Storage keys (twox128 + blake2_128Concat) are NOT computed here yet; that is a
// separate step. These functions decode values only.

import { ScaleReader } from './scale.js';

// Bounds come from the runtime config. Callers pass the live values from the
// runtime metadata; the defaults here are only for tests and must be overridden in release.
export function decodeResourceOffer(bytes, { maxCapabilitiesLen, maxZoneLen, maxGpuClassLen }) {
  const reader = new ScaleReader(bytes);
  const offer = {
    cpu: reader.u32(),
    ram: reader.u64(),
    storage: reader.u64(),
    capabilities: reader.bytesVec(maxCapabilitiesLen),
    zone: reader.bytesVec(maxZoneLen),
    virtualizationCapable: reader.bool(),
    gpuCount: reader.take(1)[0],
    gpuClass: reader.bytesVec(maxGpuClassLen),
  };
  reader.end();
  return offer;
}

export function decodeCapacityCommitment(bytes) {
  const reader = new ScaleReader(bytes);
  const committed = { cpu: reader.u32(), ram: reader.u64(), storage: reader.u64() };
  reader.end();
  return committed;
}

// Available capacity = Offers[p] - Committed[p] (ADR-038 §4). Checked: if the
// commitment exceeds the offer in any dimension the result is null, never a
// negative or wrapped number. The console shows that as an inconsistency.
export function availableCapacity(offer, committed) {
  const cpu = offer.cpu - committed.cpu;
  const ram = offer.ram - committed.ram;
  const storage = offer.storage - committed.storage;
  if (cpu < 0 || ram < 0n || storage < 0n) return null;
  return { cpu, ram, storage };
}
