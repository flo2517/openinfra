// The browser-safe entry must not import anything from Node. The test walks
// every relative import reachable from src/browser.ts and fails on a Node
// module, Buffer, process or require. It also pins the strict hex parsing.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, toHex } from "../src/browser.js";

const srcDir = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "src");

const FORBIDDEN: [string, RegExp][] = [
  ["a node: module", /["']node:[a-z_/]+["']/],
  ["a Node built-in import", /from\s+["'](fs|path|crypto|buffer|os|url|stream|util|events)["']/],
  ["Buffer", /\bBuffer\b/],
  ["process", /\bprocess\b/],
  ["require()", /\brequire\s*\(/],
];

// Comments are prose, not code: a word such as "Buffer" in a comment is fine.
function code(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
}

function reachable(entry: string): string[] {
  const seen = new Set<string>();
  const queue = [resolve(srcDir, entry)];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    const source = code(readFileSync(file, "utf8"));
    for (const match of source.matchAll(/from\s+["'](\.[^"']+)["']/g)) {
      // ./x.js in the source is ./x.ts on disk.
      queue.push(resolve(dirname(file), match[1].replace(/\.js$/, ".ts")));
    }
  }
  return [...seen];
}

test("the browser entry imports nothing from Node", () => {
  const files = reachable("browser.ts");
  assert.ok(files.length >= 4, `expected the encoder modules, found ${files.length}`);
  for (const file of files) {
    const source = code(readFileSync(file, "utf8"));
    for (const [what, pattern] of FORBIDDEN) {
      assert.doesNotMatch(source, pattern, `${file} has ${what}; the browser entry must stay Node-free`);
    }
  }
});

test("hex parsing is strict: odd length and bad characters throw", () => {
  assert.deepEqual(toHex(fromHex("00ff10")), "00ff10");
  assert.deepEqual(fromHex(""), new Uint8Array(0));
  assert.throws(() => fromHex("abc"), RangeError);
  assert.throws(() => fromHex("zz"), RangeError);
  assert.throws(() => fromHex("0x00"), RangeError);
  assert.throws(() => fromHex("ab cd"), RangeError);
});

test("signing and the salt stay in Node-only modules, outside the browser graph", () => {
  const browser = reachable("browser.ts");
  for (const node of ["envelope.ts", "salt.ts"]) {
    const file = resolve(srcDir, node);
    assert.ok(!browser.includes(file), `${node} must not be reachable from the browser entry`);
    assert.match(readFileSync(file, "utf8"), /node:crypto/, `${node} is the Node-only part`);
  }
});
