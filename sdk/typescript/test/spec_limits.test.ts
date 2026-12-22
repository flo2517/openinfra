// The shared table (sdk/vectors/spec-acceptance.json) read through the check.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkSpecLimits } from "../src/specLimits.js";

const here = dirname(fileURLToPath(import.meta.url));
const table = JSON.parse(readFileSync(join(here, "..", "..", "..", "vectors", "spec-acceptance.json"), "utf8")) as {
  cases: Array<{ name: string; cpu_cores: number; memory_mb: string; egress_mbps: number; runtime: number; expect: string; field?: string }>;
};

for (const c of table.cases) {
  test(`spec acceptance: ${c.name}`, () => {
    const input = { cpuCores: c.cpu_cores, memoryMb: BigInt(c.memory_mb), egressMbps: c.egress_mbps, runtime: c.runtime };
    if (c.expect === "accept") {
      assert.doesNotThrow(() => checkSpecLimits(input));
    } else {
      assert.throws(() => checkSpecLimits(input), new RegExp(c.field ?? ""));
    }
  });
}

test("a function spec's memory is not checked here", () => {
  assert.doesNotThrow(() => checkSpecLimits({ cpuCores: 0, memoryMb: 0n, egressMbps: 0, runtime: 1, isFunction: true }));
});
