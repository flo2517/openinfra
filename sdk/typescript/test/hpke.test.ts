// RFC 9180 base mode around the X-Wing KEM (src/experimental/hpke.ts), checked against Go in both directions.
// - Go's envelopes (sdk/vectors/hpke-interop-go.json) must open here to Go's plaintext.
// - The TypeScript envelopes (sdk/vectors/hpke-interop-typescript.json) are opened by the Go test
//   control-plane/internal/hybridkem/hpke_typescript_interop_test.go.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, toHex } from "../src/bytes.js";
import { HpkeError, open, publicKeyFromSeed, seal } from "../src/experimental/hpke.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectorsDir = join(here, "..", "..", "..", "vectors");
type Row = { name: string; seed: string; info: string; plaintext: string; envelope: string };
const goRows: Row[] = JSON.parse(readFileSync(join(vectorsDir, "hpke-interop-go.json"), "utf8"));
const tsRows: Row[] = JSON.parse(readFileSync(join(vectorsDir, "hpke-interop-typescript.json"), "utf8"));
const INFO = fromHex("6f70656e696e666f2d7465737400");

for (const row of goRows) {
  test(`${row.name}: opens Go's envelope to Go's plaintext`, () => {
    assert.equal(toHex(open(fromHex(row.seed), fromHex(row.info), fromHex(row.envelope))), row.plaintext);
  });
}

for (const row of tsRows) {
  test(`${row.name}: the committed TypeScript envelope opens to its plaintext`, () => {
    assert.equal(toHex(open(fromHex(row.seed), fromHex(row.info), fromHex(row.envelope))), row.plaintext);
  });
}

test("round trip to a fresh key", () => {
  const seed = new Uint8Array(32).fill(0x21);
  const envelope = seal(publicKeyFromSeed(seed), INFO, fromHex("6120737065"));
  assert.equal(toHex(open(seed, INFO, envelope)), "6120737065");
});

test("a wrong key does not open", () => {
  const envelope = seal(publicKeyFromSeed(new Uint8Array(32).fill(0x22)), INFO, fromHex("00"));
  assert.throws(() => open(new Uint8Array(32).fill(0x23), INFO, envelope), HpkeError);
});

test("a wrong info does not open", () => {
  const seed = new Uint8Array(32).fill(0x24);
  const envelope = seal(publicKeyFromSeed(seed), INFO, fromHex("00"));
  assert.throws(() => open(seed, fromHex("0102"), envelope), HpkeError);
});

test("a flipped byte in the encapsulation or the ciphertext does not open", () => {
  const seed = new Uint8Array(32).fill(0x25);
  const envelope = seal(publicKeyFromSeed(seed), INFO, fromHex("00112233"));
  for (const position of [0, 1119, 1120, envelope.length - 1]) {
    const bad = new Uint8Array(envelope);
    bad[position] ^= 0x01;
    assert.throws(() => open(seed, INFO, bad), HpkeError, `position ${position}`);
  }
});

test("a short envelope is refused", () => {
  assert.throws(() => open(new Uint8Array(32), INFO, new Uint8Array(100)), HpkeError);
});

test("a malformed public key is refused at seal", () => {
  assert.throws(() => seal(new Uint8Array(10), INFO, fromHex("00")));
});
