// The page may connect only to the bootnodes it is configured with (ADR-063 §7).
// No wss: wildcard. Every origin in config/bootnodes.json must appear in connect-src.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'index.html'), 'utf8');
const bootnodes = JSON.parse(readFileSync(join(root, 'config', 'bootnodes.json'), 'utf8'));
const connectSrc = html.match(/connect-src([^;"]*)/)[1].trim().split(/\s+/);

test('connect-src has no wss: wildcard', () => {
  assert.ok(!connectSrc.includes('wss:') && !connectSrc.includes('ws:'), connectSrc.join(' '));
});

test('every configured bootnode origin is listed in connect-src', () => {
  for (const origin of bootnodes) {
    assert.ok(/^wss:\/\/[^*\s/]+$/.test(origin), `bad origin ${origin}`);
    assert.ok(connectSrc.includes(origin), `${origin} missing from connect-src`);
  }
});
