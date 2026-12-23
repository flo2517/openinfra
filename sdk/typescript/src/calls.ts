// The tenant's extrinsic calls. The encoders are generated from the runtime
// metadata (src/generated, built by tools/generate-calls.mjs, ADR-062 §5); this
// file keeps the SDK's public shape and the protocol limits. The cross-language
// vectors (sdk/vectors) and the manifest test pin the result to the Go encoder
// and to the runtime.

import { fromHex } from "./bytes.js";
import { encodeLeaseRequestCompletionCall, encodeSchedulingScheduleWorkloadCall } from "./generated/calls.generated.js";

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
  /** Whole GPUs (ADR-054), default 0. */
  gpuCount?: number;
  zone: string;
  minReputationBps: number;
  requiresVM: boolean;
  durationBlocks: number;
  /** Mailbox locators, at most MAX_DELIVERY_LOCATORS, each at most LOCATOR_LEN bytes. */
  locators: string[];
}

/** request_completion(lease_id): pallet 12, call 2, then the lease id as u64 LE. */
export function encodeRequestCompletion(leaseId: bigint): Uint8Array {
  return encodeLeaseRequestCompletionCall({ leaseId });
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
  const delivery = p.locators.map((locator) => {
    const bytes = new TextEncoder().encode(locator);
    if (bytes.length > LOCATOR_LEN) {
      throw new RangeError(`locator is ${bytes.length} bytes, the limit is ${LOCATOR_LEN}`);
    }
    const padded = new Uint8Array(LOCATOR_LEN);
    padded.set(bytes);
    return padded;
  });
  return encodeSchedulingScheduleWorkloadCall({
    workloadIdHash: specHash,
    profile: p.profile,
    requirements: { cpuMillicores: p.cpuMillicores, ramMb: p.ramMB, storageGb: p.storageGB, gpuCount: p.gpuCount ?? 0 },
    constraints: {
      requiredZone: new TextEncoder().encode(p.zone),
      minReputationBps: p.minReputationBps,
      requiresVm: p.requiresVM,
    },
    duration: p.durationBlocks,
    specVersion: SPEC_VERSION_V2,
    delivery,
  });
}
