// The bytes a provider Agent signs for a metering statement (ADR-029 §6), so
// that a tenant can check a statement itself. The six counters are totals
// since the lease began, not figures for the period alone (Amendment 1). The
// genesis hash binds a statement to its chain (Amendment 3).

import { concat } from "./bytes.js";

const DOMAIN = "openinfra-metering-v3\0";

export interface MeteringStatement {
  /** Genesis block hash of the lease's chain, 32 bytes. */
  genesisHash: Uint8Array;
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
  if (statement.genesisHash.length !== 32) {
    throw new RangeError("a genesis hash is 32 bytes");
  }
  return concat(
    new TextEncoder().encode(DOMAIN),
    statement.genesisHash,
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
