// The generated runtime version constants must equal the committed version file, which
// tenant-codegen --version reads from the runtime metadata. A stale generated file fails here.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SPEC_VERSION, TRANSACTION_VERSION } from "../src/generated/runtimeVersion.generated.js";
import { SUPPORTED_SPEC_VERSION, SUPPORTED_TRANSACTION_VERSION } from "../src/rpc.js";

const here = dirname(fileURLToPath(import.meta.url));
const committed = JSON.parse(readFileSync(join(here, "..", "..", "..", "metadata", "runtime-version.json"), "utf8"));

test("the generated runtime version equals the committed metadata-derived version", () => {
  assert.equal(SPEC_VERSION, committed.spec_version);
  assert.equal(TRANSACTION_VERSION, committed.transaction_version);
});

test("the RPC preflight constants are the generated ones", () => {
  assert.equal(SUPPORTED_SPEC_VERSION, SPEC_VERSION);
  assert.equal(SUPPORTED_TRANSACTION_VERSION, TRANSACTION_VERSION);
});
