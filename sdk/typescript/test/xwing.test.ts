// EXPERIMENTAL X-Wing (src/experimental/xwing.ts) against Go's outputs: the three spec vectors
// (public key, derandomized encapsulation, decapsulation) and 18 altered ciphertexts whose Go
// decapsulation outputs are committed.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, toHex } from "../src/bytes.js";
import { decapsulate, encapsulateWithSeed, publicKeyFromSeed } from "../src/experimental/xwing.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors: { name: string; seed: string; eseed: string; pk: string; ct: string; ss: string }[] =
  JSON.parse(readFileSync(join(here, "..", "..", "test", "xwing_vectors.json"), "utf8"));
const altered: { name: string; seed: string; ct: string; ss: string; pos: number }[] =
  JSON.parse(readFileSync(join(here, "..", "..", "test", "xwing_altered.json"), "utf8"));

for (const v of vectors) {
  test(`${v.name}: the public key from the seed equals Go's`, () => {
    assert.equal(toHex(publicKeyFromSeed(fromHex(v.seed))), v.pk);
  });
  test(`${v.name}: derandomized encapsulation gives Go's ciphertext and shared secret`, () => {
    const out = encapsulateWithSeed(fromHex(v.pk), fromHex(v.eseed));
    assert.equal(toHex(out.ciphertext), v.ct);
    assert.equal(toHex(out.sharedSecret), v.ss);
  });
  test(`${v.name}: decapsulation gives the spec shared secret`, () => {
    assert.equal(toHex(decapsulate(fromHex(v.seed), fromHex(v.ct))), v.ss);
  });
}

test("altered ciphertexts decapsulate to Go's outputs", () => {
  assert.equal(altered.length, 18);
  for (const c of altered) {
    assert.equal(toHex(decapsulate(fromHex(c.seed), fromHex(c.ct))), c.ss, `${c.name} byte ${c.pos}`);
  }
});
