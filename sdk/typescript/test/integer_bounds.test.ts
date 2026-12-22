// Out-of-range integers are refused before encoding, with an error naming the
// field. Each width is checked at its maximum (accepted) and one above it (refused).
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkedInteger, u16le, u32le, u64le } from "../src/bytes.js";
import { encodeSpecPayload, type SpecPayloadInputs } from "../src/deployRequest.js";
import { encodeMortalEra } from "../src/extrinsic.js";

const base: SpecPayloadInputs = {
  workloadId: "w",
  image: "i@sha256:" + "0".repeat(64),
  cpuCores: 1,
  memoryMb: 1n,
  egressMbps: 1,
  runtime: 0,
  secrets: [],
};

test("u16le accepts 65535 and refuses 65536, naming the field", () => {
  assert.deepEqual([...u16le("profile", 0xffff)], [0xff, 0xff]);
  assert.throws(() => u16le("profile", 0x10000), /profile must be an integer from 0 to 65535/);
});

test("u32le accepts 2^32-1 and refuses 2^32, naming the field", () => {
  assert.deepEqual([...u32le("specVersion", 0xffffffff)], [0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => u32le("specVersion", 0x100000000), /specVersion must be/);
});

test("u64le accepts 2^64-1 and refuses 2^64, naming the field", () => {
  assert.equal(u64le("lease id", (1n << 64n) - 1n).length, 8);
  assert.throws(() => u64le("lease id", 1n << 64n), /lease id must be/);
  assert.throws(() => u64le("lease id", -1n), /lease id must be/);
});

test("negative, fractional, NaN and unsafe numbers are refused", () => {
  assert.throws(() => checkedInteger("x", -1, 0, 10), /x must be/);
  assert.throws(() => checkedInteger("x", 1.5, 0, 10), /x must be/);
  assert.throws(() => checkedInteger("x", Number.NaN, 0, 10), /x must be/);
  assert.throws(() => checkedInteger("x", 2 ** 53, 0, Number.MAX_VALUE), /x must be/);
});

test("spec limits: egress and runtime accept the int32 bounds and refuse one past them", () => {
  const ok = encodeSpecPayload({ ...base, egressMbps: 2147483647, runtime: 2147483647 });
  assert.ok(ok.length > 0);
  assert.throws(() => encodeSpecPayload({ ...base, egressMbps: 2147483648 }), /egress_mbps must be/);
  assert.throws(() => encodeSpecPayload({ ...base, egressMbps: -2147483649 }), /egress_mbps must be/);
  assert.throws(() => encodeSpecPayload({ ...base, egressMbps: 1.5 }), /egress_mbps must be/);
  assert.throws(() => encodeSpecPayload({ ...base, runtime: 2147483648 }), /runtime must be/);
});

test("spec memory accepts int64 max and refuses one above (it would wrap negative)", () => {
  const max = (1n << 63n) - 1n;
  assert.ok(encodeSpecPayload({ ...base, memoryMb: max }).length > 0);
  assert.throws(() => encodeSpecPayload({ ...base, memoryMb: max + 1n }), /memory_mb must be/);
  assert.throws(() => encodeSpecPayload({ ...base, memoryMb: -(1n << 63n) - 1n }), /memory_mb must be/);
});

test("mortal era refuses a negative anchor block", () => {
  assert.throws(() => encodeMortalEra(-1n), /anchor block number must be/);
  assert.equal(encodeMortalEra(0n).length, 2);
});
