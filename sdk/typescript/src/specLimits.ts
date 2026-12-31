// Refuses a spec whose limits the Agent cannot enforce, naming the field. The
// table in sdk/vectors/spec-acceptance.json holds the accepted and refused cases,
// and the Go check (ValidateSpecLimits) reads the same table. This check does not
// change the bytes of any spec: encodeSpecPayload still gives the exact bytes and does not call this check.

/** The highest runtime the SDK accepts: 0 (unspecified, Docker), 1 (container), 2 (VM). */
export const MAX_RUNTIME = 2;

export interface SpecLimits {
  cpuCores: number;
  memoryMb: bigint;
  egressMbps: number;
  runtime: number;
  /** A function spec carries its memory in the function block, so memoryMb is not checked. */
  isFunction?: boolean;
}

// The upper bounds on CPU and memory depend on each Agent's settings, so the
// client cannot check them; it checks only the lowest order an Agent takes.
export function checkSpecLimits(p: SpecLimits): void {
  if (!p.isFunction && !(p.cpuCores >= 0.01)) {
    throw new RangeError(`cpu_cores must be at least 0.01, got ${p.cpuCores}`);
  }
  if (!p.isFunction && p.memoryMb < 1n) {
    throw new RangeError(`memory_mb must be at least 1, got ${p.memoryMb}`);
  }
  if (!Number.isSafeInteger(p.egressMbps) || p.egressMbps < 0) {
    throw new RangeError(`egress_mbps must be an integer at least 0, got ${p.egressMbps}`);
  }
  if (!Number.isSafeInteger(p.runtime) || p.runtime < 0 || p.runtime > MAX_RUNTIME) {
    throw new RangeError(`runtime must be 0 to ${MAX_RUNTIME}, got ${p.runtime}`);
  }
}
