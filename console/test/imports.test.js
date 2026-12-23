// Every module the page loads must exist. Follows the relative imports of app.js and
// of every src/ module it reaches, and the importmap's bare specifiers. A missing file
// is a page that never starts, which the Node unit tests alone do not catch.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const IMPORT = /(?:import\s[^'"]*?from\s*|import\s*)['"](\.{1,2}\/[^'"]+)['"]/g;

test('every relative import reachable from app.js exists', () => {
  const seen = new Set();
  const missing = [];
  const visit = (file) => {
    if (seen.has(file)) return;
    seen.add(file);
    if (!existsSync(file)) {
      missing.push(file);
      return;
    }
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(IMPORT)) visit(resolve(dirname(file), match[1]));
  };
  visit(join(root, 'app.js'));
  assert.deepEqual(missing, []);
  assert.ok(seen.size > 5, 'the walk reached the page modules');
});

test('every importmap target exists', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  const map = JSON.parse(html.match(/<script type="importmap">([\s\S]*?)<\/script>/)[1]);
  for (const target of Object.values(map.imports)) {
    assert.ok(existsSync(join(root, target)), `importmap target ${target} is missing`);
  }
});
