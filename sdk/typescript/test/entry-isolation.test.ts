// The browser entry and the root entry must not reach the experimental code or the noble dependency. This walks
// the compiled import graph from browser.js and index.js (relative imports) and asserts no file reached is
// under experimental/ and none imports a bare @noble specifier.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const srcDir = resolve(here, "..", "src");

function importsOf(file: string): string[] {
  const text = readFileSync(file, "utf8");
  const specifiers: string[] = [];
  for (const match of text.matchAll(/(?:from\s+|import\s*\(\s*|import\s+)["']([^"']+)["']/g)) {
    specifiers.push(match[1]);
  }
  return specifiers;
}

test("nothing under experimental/ or the noble dependency is reachable from the browser or root entry", () => {
  const seen = new Set<string>();
  const queue = [join(srcDir, "browser.js"), join(srcDir, "index.js")];
  while (queue.length > 0) {
    const file = queue.pop() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    assert.ok(!file.includes(`${join("src", "experimental")}`), `${file} is reachable from an entry point`);
    for (const specifier of importsOf(file)) {
      assert.ok(!specifier.startsWith("@noble/"), `${file} imports ${specifier}`);
      if (specifier.startsWith(".")) {
        const target = resolve(dirname(file), specifier);
        assert.ok(!target.includes(join("src", "experimental")), `${file} imports the experimental module ${specifier}`);
        queue.push(target);
      }
    }
  }
  assert.ok(seen.size > 2, "the walk should reach the SDK's own modules");
});
