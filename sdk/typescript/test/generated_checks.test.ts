// The generator's compact and unit-enum checks, through the exported helpers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkedCompact, checkedVariant } from "../src/generated/calls.generated.js";

test("compact accepts a non-negative integer and refuses negative, fractional and unsafe numbers", () => {
  assert.equal(checkedCompact("length", 0), 0n);
  assert.equal(checkedCompact("length", (1n << 64n) - 1n), (1n << 64n) - 1n);
  assert.throws(() => checkedCompact("length", -1), /length must be at least 0/);
  assert.throws(() => checkedCompact("length", 1.5), /length must be a safe integer/);
  assert.throws(() => checkedCompact("length", 2 ** 53), /length must be a safe integer/);
});

test("a unit enum accepts a listed variant and refuses any other value, naming the field", () => {
  assert.equal(checkedVariant("runtime", 2, [0, 1, 2]), 2);
  assert.throws(() => checkedVariant("runtime", 3, [0, 1, 2]), /runtime must be one of 0, 1, 2, got 3/);
  assert.throws(() => checkedVariant("runtime", -1, [0, 1, 2]), /runtime must be one of/);
});
