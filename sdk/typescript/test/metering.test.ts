// The metering statement bytes must equal what the Go Control Plane wrote into
// sdk/vectors/metering-statement.json, which the Rust Agent is checked against
// too.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { fromHex, toHex } from "../src/bytes.js";
import { publicKeyFromSeed, signMessage } from "../src/envelope.js";
import { meteringSignedBytes } from "../src/metering.js";

const here = dirname(fileURLToPath(import.meta.url));
// dist/test -> sdk/vectors
const vectors = JSON.parse(
  readFileSync(join(here, "..", "..", "..", "vectors", "metering-statement.json"), "utf8"),
);

test("metering statements are signed over the shared bytes", () => {
  const seed = fromHex(vectors.test_only_seed);
  assert.equal(toHex(publicKeyFromSeed(seed)), vectors.public_key);
  assert.ok(vectors.statements.length > 0);
  for (const v of vectors.statements) {
    const message = meteringSignedBytes({
      genesisHash: fromHex(v.genesis_hash),
      workloadId: v.workload_id,
      leaseId: v.lease_id,
      sequence: BigInt(v.sequence),
      periodStart: BigInt(v.period_start),
      periodEnd: BigInt(v.period_end),
      meteringSchemaVersion: v.metering_schema_version,
      cpuCoreSeconds: BigInt(v.cpu_core_seconds),
      ramMbSeconds: BigInt(v.ram_mb_seconds),
      storageGbSeconds: BigInt(v.storage_gb_seconds),
      networkEgressMb: BigInt(v.network_egress_mb),
      networkIngressMb: BigInt(v.network_ingress_mb),
      gpuSeconds: BigInt(v.gpu_seconds),
      finalStatement: v.final_statement,
    });
    assert.equal(toHex(message), v.signed_bytes, v.name);
    assert.equal(toHex(signMessage(seed, message)), v.signature, v.name);
  }
});
