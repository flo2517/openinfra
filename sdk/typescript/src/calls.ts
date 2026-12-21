// The tenant's extrinsic calls, encoded by hand exactly as the Go client
// (pkg/tenantclient) encodes them. Indices are pinned to the runtime and
// checked by the cross-language vectors in sdk/vectors.

import { concat, fromHex, u16le, u32le, u64le } from "./bytes.js";
import { compact } from "./scale.js";

export const SCHEDULING_PALLET_INDEX = 19;
export const SCHEDULE_WORKLOAD_CALL_INDEX = 0;
export const LEASE_PALLET_INDEX = 12;
export const REQUEST_COMPLETION_CALL_INDEX = 2;
export const SPEC_VERSION_V2 = 2;
export const MAX_DELIVERY_LOCATORS = 2;
export const LOCATOR_LEN = 128;

export interface ScheduleParams {
  /** 32-byte spec commitment, hex. */
  specHashHex: string;
  profile: number;
  cpuMillicores: number;
  ramMB: bigint;
  storageGB: bigint;
  zone: string;
  minReputationBps: number;
  requiresVM: boolean;
  durationBlocks: number;
  /** Mailbox locators, at most MAX_DELIVERY_LOCATORS, each at most LOCATOR_LEN bytes. */
  locators: string[];
}

/** request_completion(lease_id): pallet 12, call 2, then the lease id as u64 LE. */
export function encodeRequestCompletion(leaseId: bigint): Uint8Array {
  return concat(Uint8Array.of(LEASE_PALLET_INDEX, REQUEST_COMPLETION_CALL_INDEX), u64le(leaseId));
}

/** schedule_workload(...) with the trailing delivery argument (ADR-045 §4). */
export function encodeScheduleWorkload(p: ScheduleParams): Uint8Array {
  const specHash = fromHex(p.specHashHex);
  if (specHash.length !== 32) {
    throw new RangeError("spec hash must be 32 bytes");
  }
  if (p.locators.length > MAX_DELIVERY_LOCATORS) {
    throw new RangeError(`at most ${MAX_DELIVERY_LOCATORS} delivery locators`);
  }
  const zone = new TextEncoder().encode(p.zone);
  const parts: Uint8Array[] = [
    Uint8Array.of(SCHEDULING_PALLET_INDEX, SCHEDULE_WORKLOAD_CALL_INDEX),
    specHash,
    Uint8Array.of(p.profile),
    u32le(p.cpuMillicores),
    u64le(p.ramMB),
    u64le(p.storageGB),
    compact(BigInt(zone.length)),
    zone,
    u16le(p.minReputationBps),
    Uint8Array.of(p.requiresVM ? 1 : 0),
    u32le(p.durationBlocks),
    Uint8Array.of(SPEC_VERSION_V2),
    compact(BigInt(p.locators.length)),
  ];
  for (const locator of p.locators) {
    const bytes = new TextEncoder().encode(locator);
    if (bytes.length > LOCATOR_LEN) {
      throw new RangeError(`locator is ${bytes.length} bytes, the limit is ${LOCATOR_LEN}`);
    }
    const padded = new Uint8Array(LOCATOR_LEN);
    padded.set(bytes);
    parts.push(padded);
  }
  return concat(...parts);
}
