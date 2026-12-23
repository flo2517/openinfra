// CR8: the policy must close base-uri, form-action and object-src, which
// default-src does not cover. Checked in the page and in the generator.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cspLine } from '../scripts/sync-network.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const REQUIRED = ["base-uri 'none'", "form-action 'none'", "object-src 'none'"];

test('the page policy closes base-uri, form-action and object-src', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  for (const directive of REQUIRED) assert.ok(html.includes(directive), directive);
});

test('the generator writes the same directives', () => {
  const line = cspLine([]);
  for (const directive of REQUIRED) assert.ok(line.includes(directive), directive);
});
