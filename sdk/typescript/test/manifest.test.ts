// The call indices and argument lists that the TypeScript SDK encodes must
// equal what the runtime metadata says. sdk/metadata/tenant-calls.json is
// generated from sdk/metadata/runtime-metadata.hex by blockchain/tools/
// tenant-codegen, and CI fails when that file is stale. So a runtime change
// that renumbers or reshapes a call stops this test, not a signed extrinsic.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  LEASE_PALLET_INDEX,
  REQUEST_COMPLETION_CALL_INDEX,
  SCHEDULE_WORKLOAD_CALL_INDEX,
  SCHEDULING_PALLET_INDEX,
} from "../src/calls.js";

interface Manifest {
  metadata_version: number;
  pallets: { name: string; index: number; calls: { name: string; index: number; args: { name: string; type: string }[] }[] }[];
}

const here = dirname(fileURLToPath(import.meta.url));
const manifest: Manifest = JSON.parse(
  readFileSync(join(here, "..", "..", "..", "metadata", "tenant-calls.json"), "utf8"),
);

function pallet(name: string) {
  const found = manifest.pallets.find((p) => p.name === name);
  assert.ok(found, `pallet ${name} is missing from the manifest`);
  return found;
}

function call(palletName: string, callName: string) {
  const found = pallet(palletName).calls.find((c) => c.name === callName);
  assert.ok(found, `${palletName}::${callName} is missing from the manifest`);
  return found;
}

test("the manifest is metadata V14", () => {
  assert.equal(manifest.metadata_version, 14);
});

test("pallet and call indices match the runtime", () => {
  assert.equal(pallet("Scheduling").index, SCHEDULING_PALLET_INDEX);
  assert.equal(call("Scheduling", "schedule_workload").index, SCHEDULE_WORKLOAD_CALL_INDEX);
  assert.equal(pallet("Lease").index, LEASE_PALLET_INDEX);
  assert.equal(call("Lease", "request_completion").index, REQUEST_COMPLETION_CALL_INDEX);
});

test("schedule_workload has the seven arguments the encoder writes, in order", () => {
  const args = call("Scheduling", "schedule_workload").args.map((a) => a.name);
  assert.deepEqual(args, [
    "workload_id_hash",
    "profile",
    "requirements",
    "constraints",
    "duration",
    "spec_version",
    "delivery",
  ]);
});

test("request_completion takes one u64 lease id", () => {
  assert.deepEqual(call("Lease", "request_completion").args, [{ name: "lease_id", type: "u64" }]);
});
