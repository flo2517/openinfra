// The spec payload: the proto3 encoding of agent.proto's DeployRequest, as
// BuildSpecBytes writes it after the 32-byte salt (ADR-045 §2, ADR-062 §5).
// It follows proto3 wire rules: fields in number order, a scalar equal to its
// default is omitted, a message is always present, and the lengths are varints.
// Checked byte for byte against the Go encoder in sdk/vectors (spec_payload).

import { checkedBigInt, checkedInteger, concat } from "./bytes.js";

/** agent.proto's Runtime enum. */
export const RUNTIME_UNSPECIFIED = 0;
export const RUNTIME_CONTAINER = 1;
export const RUNTIME_VM = 2;

export interface SpecSecret {
  name: string;
  value: Uint8Array;
}

export interface SpecPayloadInputs {
  workloadId: string;
  image: string;
  /** Stored as float32 on the wire; pass the value the Agent should enforce. */
  cpuCores: number;
  memoryMb: bigint;
  egressMbps: number;
  runtime: number;
  secrets: SpecSecret[];
}

const WIRE_VARINT = 0;
const WIRE_FIXED32 = 5;
const WIRE_LEN = 2;
const utf8 = new TextEncoder();

function varint(value: bigint): Uint8Array {
  const out: number[] = [];
  // Negative proto int values sign-extend to 64 bits; callers pass checked values.
  let rest = BigInt.asUintN(64, value);
  do {
    let byte = Number(rest & 0x7fn);
    rest >>= 7n;
    if (rest !== 0n) byte |= 0x80;
    out.push(byte);
  } while (rest !== 0n);
  return Uint8Array.from(out);
}

function tag(field: number, wire: number): Uint8Array {
  return varint(BigInt((field << 3) | wire));
}

function lengthDelimited(field: number, body: Uint8Array): Uint8Array {
  return concat(tag(field, WIRE_LEN), varint(BigInt(body.length)), body);
}

function stringField(field: number, value: string): Uint8Array {
  const bytes = utf8.encode(value);
  return bytes.length === 0 ? new Uint8Array(0) : lengthDelimited(field, bytes);
}

function bytesField(field: number, value: Uint8Array): Uint8Array {
  return value.length === 0 ? new Uint8Array(0) : lengthDelimited(field, value);
}

function varintField(field: number, value: bigint): Uint8Array {
  return value === 0n ? new Uint8Array(0) : concat(tag(field, WIRE_VARINT), varint(value));
}

function floatField(field: number, value: number): Uint8Array {
  // proto3 omits +0.0 but keeps -0.0 (its bit pattern is not zero).
  if (value === 0 && !Object.is(value, -0)) return new Uint8Array(0);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setFloat32(0, value, true);
  return concat(tag(field, WIRE_FIXED32), out);
}

const INT32_MIN = -2147483648;
const INT32_MAX = 2147483647;
const INT64_MIN = -(1n << 63n);
const INT64_MAX = (1n << 63n) - 1n;

// The limits are refused when they fall outside the width the proto field
// carries, before any byte is written: a wrapped value would be a different
// limit from the one the tenant asked for.
function resourceLimits(p: SpecPayloadInputs): Uint8Array {
  return concat(
    floatField(1, p.cpuCores),
    varintField(2, checkedBigInt("memory_mb", p.memoryMb, INT64_MIN, INT64_MAX)),
    varintField(3, BigInt(checkedInteger("egress_mbps", p.egressMbps, INT32_MIN, INT32_MAX))),
  );
}

function secretFile(s: SpecSecret): Uint8Array {
  return concat(stringField(1, s.name), bytesField(2, s.value));
}

/**
 * The DeployRequest payload for BuildSpecBytes (the bytes after the salt).
 * This encoder does not call checkSpecLimits: it gives the exact bytes, and the
 * acceptance of the limits is checked separately (specLimits.ts).
 */
export function encodeSpecPayload(p: SpecPayloadInputs): Uint8Array {
  const parts: Uint8Array[] = [
    stringField(1, p.workloadId),
    stringField(3, p.image),
    // limits is a message field: present even when every value is a default.
    lengthDelimited(4, resourceLimits(p)),
    varintField(6, BigInt(checkedInteger("runtime", p.runtime, INT32_MIN, INT32_MAX))),
  ];
  for (const secret of p.secrets) {
    parts.push(lengthDelimited(12, secretFile(secret)));
  }
  return concat(...parts);
}
