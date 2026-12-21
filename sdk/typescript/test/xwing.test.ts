// The X-Wing KEM (src/experimental/xwing.ts) against Go's outputs: the three draft spec vectors and 18 altered
// ciphertexts. The derandomized encapsulation is called on @noble/post-quantum directly, because the SDK does
// not export it (a chosen seed repeats the shared secret).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { fromHex, toHex } from "../src/bytes.js";
import { decapsulate, encapsulate, publicKeyFromSeed, XWingError } from "../src/experimental/xwing.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectorsDir = join(here, "..", "..", "test");
const vectors: { name: string; seed: string; eseed: string; pk: string; ct: string; ss: string }[] =
  JSON.parse(readFileSync(join(vectorsDir, "xwing_vectors.json"), "utf8"));
const altered: { name: string; seed: string; ct: string; ss: string; pos: number }[] =
  JSON.parse(readFileSync(join(vectorsDir, "xwing_altered.json"), "utf8"));

for (const v of vectors) {
  test(`${v.name}: the public key from the seed equals Go's`, () => {
    assert.equal(toHex(publicKeyFromSeed(fromHex(v.seed))), v.pk);
  });
  test(`${v.name}: derandomized encapsulation (library call) gives Go's ciphertext and shared secret`, () => {
    const out = ml_kem768_x25519.encapsulate(fromHex(v.pk), fromHex(v.eseed));
    assert.equal(toHex(out.cipherText), v.ct);
    assert.equal(toHex(out.sharedSecret), v.ss);
  });
  test(`${v.name}: decapsulation gives the spec shared secret`, () => {
    assert.equal(toHex(decapsulate(fromHex(v.seed), fromHex(v.ct))), v.ss);
  });
  test(`${v.name}: encapsulation to the public key round-trips through decapsulation`, () => {
    const { ciphertext, sharedSecret } = encapsulate(fromHex(v.pk));
    assert.equal(ciphertext.length, 1120);
    assert.equal(toHex(decapsulate(fromHex(v.seed), ciphertext)), toHex(sharedSecret));
  });
}

test("altered ciphertexts decapsulate to Go's outputs", () => {
  assert.equal(altered.length, 18);
  for (const c of altered) {
    assert.equal(toHex(decapsulate(fromHex(c.seed), fromHex(c.ct))), c.ss, `${c.name} byte ${c.pos}`);
  }
});

test("a seed that is not 32 bytes is refused", () => {
  assert.throws(() => publicKeyFromSeed(new Uint8Array(31)), XWingError);
  assert.throws(() => decapsulate(new Uint8Array(33), new Uint8Array(1120)), XWingError);
});

test("a ciphertext one byte short or long is refused", () => {
  assert.throws(() => decapsulate(new Uint8Array(32), new Uint8Array(1119)), XWingError);
  assert.throws(() => decapsulate(new Uint8Array(32), new Uint8Array(1121)), XWingError);
});

test("a public key of the wrong length is refused", () => {
  assert.throws(() => encapsulate(new Uint8Array(1215)), XWingError);
  assert.throws(() => encapsulate(new Uint8Array(1217)), XWingError);
});

test("an ML-KEM key with out-of-range coefficients is refused", () => {
  const seed = fromHex(vectors[0].seed);
  const pk = publicKeyFromSeed(seed);
  pk.fill(0xff, 0, 1184);
  assert.throws(() => encapsulate(pk), XWingError);
});

test("a low-order X25519 part (all zero, or one) in a public key is refused", () => {
  const pk = publicKeyFromSeed(fromHex(vectors[0].seed));
  for (const low of [new Uint8Array(32), Uint8Array.from([1, ...new Uint8Array(31)])]) {
    const bad = new Uint8Array(pk);
    bad.set(low, 1184);
    assert.throws(() => encapsulate(bad), XWingError);
  }
});

test("a low-order X25519 part (all zero, or one) in a ciphertext is refused", () => {
  const ct = fromHex(vectors[0].ct);
  for (const low of [new Uint8Array(32), Uint8Array.from([1, ...new Uint8Array(31)])]) {
    const bad = new Uint8Array(ct);
    bad.set(low, 1088);
    assert.throws(() => decapsulate(fromHex(vectors[0].seed), bad), XWingError);
  }
});
