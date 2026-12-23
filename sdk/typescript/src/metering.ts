// The bytes a provider Agent signs for a metering statement (ADR-029 §6), so
// that a tenant can check a statement itself. The six counters are totals
// since the lease began, not figures for the period alone (Amendment 1).

import { concat } from "./bytes.js";

const DOMAIN = "openinfra-metering-v2\0";

export interface MeteringStatement {
  workloadId: string;
  leaseId: string;
  sequence: bigint;
  periodStart: bigint;
  periodEnd: bigint;
  meteringSchemaVersion: number;
  cpuCoreSeconds: bigint;
  ramMbSeconds: bigint;
  storageGbSeconds: bigint;
  networkEgressMb: bigint;
  networkIngressMb: bigint;
  gpuSeconds: bigint;
  finalStatement: boolean;
}

function u32be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError("value does not fit in u32");
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function u64be(value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new RangeError("value does not fit in u64");
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, false);
  return out;
}

function lengthPrefixed(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  return concat(u32be(bytes.length), bytes);
}

export function meteringSignedBytes(statement: MeteringStatement): Uint8Array {
  return concat(
    new TextEncoder().encode(DOMAIN),
    lengthPrefixed(statement.workloadId),
    lengthPrefixed(statement.leaseId),
    u64be(statement.sequence),
    u64be(statement.periodStart),
    u64be(statement.periodEnd),
    u32be(statement.meteringSchemaVersion),
    u64be(statement.cpuCoreSeconds),
    u64be(statement.ramMbSeconds),
    u64be(statement.storageGbSeconds),
    u64be(statement.networkEgressMb),
    u64be(statement.networkIngressMb),
    u64be(statement.gpuSeconds),
    Uint8Array.of(statement.finalStatement ? 1 : 0),
  );
}
