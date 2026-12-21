// Cross-language checks: every value here must equal what the Go encoders
// produced into sdk/vectors/tenant-vectors.json (see
// control-plane/pkg/tenantclient/sdk_vectors_test.go).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  compact,
  encodeRequestCompletion,
  encodeScheduleWorkload,
  envelopeDigest,
  fromHex,
  deriveSpecSalt,
  publicKeyFromSeed,
  signEnvelope,
  toHex,
} from "../src/index.js";

interface Vectors {
  spec_payload: {
    name: string;
    workload_id: string;
    image: string;
    cpu_cores: number;
    memory_mb: number;
    egress_mbps: number;
    runtime: number;
    secrets: { name: string; value: string }[] | null;
    payload: string;
  }[];
  compact: { value: number; hex: string }[];
  request_completion: { lease_id: number; call: string }[];
  schedule_workload: {
    name: string;
    spec_hash: string;
    profile: number;
    cpu_millicores: number;
    ram_mb: number;
    storage_gb: number;
    zone: string;
    min_reputation_bps: number;
    requires_vm: boolean;
    duration_blocks: number;
    locators: string[];
    call: string;
  }[];
  envelope: {
    seed: string;
    pubkey: string;
    genesis: string;
    lease_id: number;
    envelope: string;
    digest: string;
    signature: string;
  }[];
  spec_salt: { seed: string; genesis: string; workload_id: string; salt: string }[];
}

// dist/test -> sdk/vectors
const here = dirname(fileURLToPath(import.meta.url));
const vectors: Vectors = JSON.parse(
  readFileSync(join(here, "..", "..", "..", "vectors", "tenant-vectors.json"), "utf8"),
);

test("compact matches the Go encoder for every vector", () => {
  for (const v of vectors.compact) {
    assert.equal(toHex(compact(BigInt(v.value))), v.hex, `compact(${v.value})`);
  }
});

test("request_completion matches the Go encoder", () => {
  for (const v of vectors.request_completion) {
    assert.equal(toHex(encodeRequestCompletion(BigInt(v.lease_id))), v.call, `lease ${v.lease_id}`);
  }
});

test("schedule_workload matches the Go encoder byte for byte", () => {
  for (const v of vectors.schedule_workload) {
    const call = encodeScheduleWorkload({
      specHashHex: v.spec_hash,
      profile: v.profile,
      cpuMillicores: v.cpu_millicores,
      ramMB: BigInt(v.ram_mb),
      storageGB: BigInt(v.storage_gb),
      zone: v.zone,
      minReputationBps: v.min_reputation_bps,
      requiresVM: v.requires_vm,
      durationBlocks: v.duration_blocks,
      locators: v.locators,
    });
    assert.equal(toHex(call), v.call, v.name);
  }
});

test("schedule_workload refuses a third locator", () => {
  assert.throws(() =>
    encodeScheduleWorkload({
      specHashHex: "00".repeat(32),
      profile: 1,
      cpuMillicores: 1,
      ramMB: 1n,
      storageGB: 1n,
      zone: "",
      minReputationBps: 0,
      requiresVM: false,
      durationBlocks: 1,
      locators: ["a", "b", "c"],
    }),
  );
});

test("the envelope digest and signature match the Go signer", () => {
  for (const v of vectors.envelope) {
    const seed = fromHex(v.seed);
    const genesis = fromHex(v.genesis);
    const envelope = fromHex(v.envelope);
    assert.equal(toHex(publicKeyFromSeed(seed)), v.pubkey, "public key");
    assert.equal(toHex(envelopeDigest(genesis, BigInt(v.lease_id), envelope)), v.digest, "digest");
    assert.equal(toHex(signEnvelope(seed, genesis, BigInt(v.lease_id), envelope)), v.signature, "signature");
  }
});

test("the derived spec salt equals the Go vectors and refuses a non-canonical id", () => {
  assert.ok(vectors.spec_salt.length >= 2, "the vector file has spec salt cases");
  for (const v of vectors.spec_salt) {
    const got = deriveSpecSalt(fromHex(v.seed), fromHex(v.genesis), v.workload_id);
    assert.equal(toHex(got), v.salt, `salt for ${v.workload_id}`);
  }
  const first = vectors.spec_salt[0];
  assert.throws(
    () => deriveSpecSalt(fromHex(first.seed), fromHex(first.genesis), first.workload_id.replace(/-/g, "")),
    RangeError,
  );
});

test("the DeployRequest payload equals the Go encoder for every spec vector", async () => {
  const { encodeSpecPayload } = await import("../src/deployRequest.js");
  assert.ok(vectors.spec_payload.length >= 3, "the vector file has spec payload cases");
  for (const v of vectors.spec_payload) {
    const got = encodeSpecPayload({
      workloadId: v.workload_id,
      image: v.image,
      cpuCores: v.cpu_cores,
      memoryMb: BigInt(v.memory_mb),
      egressMbps: v.egress_mbps,
      runtime: v.runtime,
      secrets: (v.secrets ?? []).map((s) => ({ name: s.name, value: new TextEncoder().encode(s.value) })),
    });
    assert.equal(toHex(got), v.payload, `payload for ${v.name}`);
  }
});
