// Regenerates sdk/vectors/hpke-interop-typescript.json: envelopes sealed by this SDK, for the Go test
// control-plane/internal/hybridkem/hpke_typescript_interop_test.go. Run after `npm run build`.
// Seeds and plaintexts are fixed; the envelopes are randomized, so regenerating changes them.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { open, publicKeyFromSeed, seal } from "../dist/src/experimental/hpke.js";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "vectors", "hpke-interop-typescript.json");
const hex = (b) => Buffer.from(b).toString("hex");
const rows = [];
for (let i = 0; i < 4; i++) {
  const seed = createHash("sha256").update(`hpke-interop-typescript-${i}`).digest();
  const info = Buffer.from(`openinfra-spec-envelope-v2\x00typescript-interop-${i}`);
  const plaintext = Buffer.from(`typescript spec payload ${i}`);
  const envelope = seal(publicKeyFromSeed(seed), info, plaintext);
  if (hex(open(seed, info, envelope)) !== hex(plaintext)) throw new Error("the SDK's own round trip failed");
  rows.push({ name: `typescript-seal-${i}`, producer: "typescript", seed: hex(seed), info: hex(info), plaintext: hex(plaintext), envelope: hex(envelope) });
}
writeFileSync(out, JSON.stringify(rows, null, 1) + "\n");
console.log(`wrote ${rows.length} rows to ${out}`);
