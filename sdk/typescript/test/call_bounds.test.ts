// Each argument of the public call encoders is checked at its width: the maximum
// is accepted, one above it is refused, and negative, fractional and unsafe
// numbers are refused. The refusal names the argument.
import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeRequestCompletion, encodeScheduleWorkload, type ScheduleParams } from "../src/calls.js";

const HASH = "00".repeat(32);
const base: ScheduleParams = {
  specHashHex: HASH,
  profile: 1,
  cpuMillicores: 1,
  ramMB: 1n,
  storageGB: 1n,
  zone: "",
  minReputationBps: 0,
  requiresVM: false,
  durationBlocks: 1,
  locators: [],
};

const numberFields: Array<[keyof ScheduleParams, number, string]> = [
  ["profile", 0xff, "profile"],
  ["cpuMillicores", 0xffffffff, "cpuMillicores"],
  ["minReputationBps", 0xffff, "minReputationBps"],
  ["durationBlocks", 0xffffffff, "duration"],
];

for (const [field, max, label] of numberFields) {
  test(`schedule_workload ${String(field)}: maximum accepted, the rest refused`, () => {
    assert.ok(encodeScheduleWorkload({ ...base, [field]: max }).length > 0);
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: max + 1 }), new RegExp(label));
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: -1 }), new RegExp(label));
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: 1.5 }), new RegExp(label));
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: 2 ** 53 }), new RegExp(label));
  });
}

const u64Max = (1n << 64n) - 1n;
const bigintFields: Array<[keyof ScheduleParams, string]> = [
  ["ramMB", "requirements\\.ramMb"],
  ["storageGB", "requirements\\.storageGb"],
];

for (const [field, label] of bigintFields) {
  test(`schedule_workload ${String(field)}: u64 maximum accepted, one above refused`, () => {
    assert.ok(encodeScheduleWorkload({ ...base, [field]: u64Max }).length > 0);
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: u64Max + 1n }), new RegExp(label));
    assert.throws(() => encodeScheduleWorkload({ ...base, [field]: -1n }), new RegExp(label));
  });
}

test("request_completion leaseId: u64 maximum accepted, one above and negative refused", () => {
  assert.equal(encodeRequestCompletion(u64Max).length, 10);
  assert.throws(() => encodeRequestCompletion(u64Max + 1n), /leaseId/);
  assert.throws(() => encodeRequestCompletion(-1n), /leaseId/);
});
