// SS58 addresses: a published vector, the refusals, and the account the nonce read sends.

import { test } from "node:test";
import assert from "node:assert/strict";
import { fromHex, toHex } from "../src/bytes.js";
import { ss58Decode, ss58Encode, SS58Error } from "../src/ss58.js";

// Alice's public key and its generic (prefix 42) address, as published with the Substrate docs.
const ALICE_KEY = fromHex("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d");
const ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

test("the published vector encodes and decodes", () => {
  assert.equal(ss58Encode(ALICE_KEY), ALICE);
  assert.equal(toHex(ss58Decode(ALICE)), toHex(ALICE_KEY));
});

test("a hex account is refused", () => {
  assert.throws(() => ss58Decode("0x" + toHex(ALICE_KEY)), SS58Error);
});

test("a changed character fails the checksum", () => {
  const flipped = ALICE.slice(0, -1) + (ALICE.endsWith("a") ? "b" : "a");
  assert.throws(() => ss58Decode(flipped), SS58Error);
});

test("another prefix is refused", () => {
  assert.throws(() => ss58Decode(ss58Encode(ALICE_KEY, 0)), SS58Error);
});

test("a short account is refused on encode", () => {
  assert.throws(() => ss58Encode(new Uint8Array(31).fill(1)), SS58Error);
});
