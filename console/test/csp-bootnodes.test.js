// The page may connect only to configured bootnodes (ADR-063 §7). The list lives
// in config/bootnodes.json; scripts/sync-network.mjs writes the CSP and the
// network module from it. These tests check the rule, the sync, and a sample list.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateOrigins, cspLine, applyCsp, networkConfigModule } from '../scripts/sync-network.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SAMPLE = ['wss://boot-a.example.org:443', 'wss://boot-b.example.org'];

test('the committed files are in step with config/bootnodes.json', () => {
  const origins = validateOrigins(JSON.parse(readFileSync(join(root, 'config', 'bootnodes.json'), 'utf8')));
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  assert.equal(applyCsp(html, origins), html, 'index.html CSP is stale: run node scripts/sync-network.mjs');
  assert.equal(readFileSync(join(root, 'src', 'network-config.js'), 'utf8'), networkConfigModule(origins));
});

test('a sample list puts exactly those origins into connect-src, with no wss: wildcard', () => {
  const line = cspLine(SAMPLE);
  assert.match(line, /connect-src 'self' wss:\/\/boot-a\.example\.org:443 wss:\/\/boot-b\.example\.org;/);
  assert.ok(!/connect-src[^;]*\bwss:(?!\/)/.test(line), 'wildcard wss: must never appear');
});

test('applyCsp rewrites only the marked block', () => {
  const html = '<head>\n  <!-- sync-network:begin -->\n  old\n  <!-- sync-network:end -->\n<p>keep</p>';
  const out = applyCsp(html, SAMPLE);
  assert.ok(out.includes('connect-src \'self\' wss://boot-a.example.org:443'));
  assert.ok(out.endsWith('<p>keep</p>'));
});

test('validateOrigins refuses wildcards, paths, non-loopback plain ws and non-arrays', () => {
  for (const bad of [['wss://*.example.org'], ['wss://host/path'], ['ws://boot.example.org:30335'], ['https://x'], 'wss://x']) {
    assert.throws(() => validateOrigins(bad), /bootnode|array/, JSON.stringify(bad));
  }
});

test('a loopback ws origin is accepted for the dev live check only', () => {
  assert.deepEqual(validateOrigins(['ws://127.0.0.1:30335']), ['ws://127.0.0.1:30335']);
  assert.match(cspLine(['ws://127.0.0.1:30335']), /connect-src 'self' ws:\/\/127\.0\.0\.1:30335;/);
});
