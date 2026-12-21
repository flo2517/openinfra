// The vendored SDK encoder is the real one: the preview is tested against its output.
// The import-map hash in index.html must match the CSP the sync script writes (ADR-063 §7).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { encodeScheduleWorkload } from '../vendor/tenant-sdk/browser.js';
import { preview } from '../src/deploy-preview.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

test('the preview encodes the real schedule_workload call (pallet 19, call 0)', () => {
  const result = preview({
    specHashHex: '11'.repeat(32),
    cpuMillicores: '1000',
    ramMB: '512',
    storageGB: '1',
    durationBlocks: '10',
    zone: '',
    minReputationBps: '0',
    requiresVM: false,
    locators: [],
    profile: 0,
  }, encodeScheduleWorkload);
  assert.equal(result.ok, true);
  assert.ok(result.callHex.startsWith('1300'), result.callHex.slice(0, 8));
  assert.ok(result.callHex.length > 8);
});

test('the import map hash in index.html matches its text', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  const importMap = html.match(/<script type="importmap">(.*?)<\/script>/)[1];
  const digest = 'sha256-' + createHash('sha256').update(importMap).digest('base64');
  assert.ok(html.includes(`'${digest}'`), 'the CSP hash is stale: update script-src and scripts/sync-network.mjs');
});
