// The vendored SDK copy must be exactly what was recorded when it was vendored
// (MANIFEST.sha256). A hand edit or a partial copy fails here. The check against
// a fresh SDK build is scripts/check-sdk-vendor.mjs, run with the SDK's dist.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const vendor = join(dirname(fileURLToPath(import.meta.url)), '..', 'vendor', 'tenant-sdk');

test('every vendored SDK file matches its recorded sha256', () => {
  const lines = readFileSync(join(vendor, 'MANIFEST.sha256'), 'utf8').trim().split('\n');
  assert.ok(lines.length >= 5, 'manifest lists the vendored files');
  for (const line of lines) {
    const [digest, path] = line.trim().split(/\s+/);
    const actual = createHash('sha256').update(readFileSync(join(vendor, path))).digest('hex');
    assert.equal(actual, digest, `${path} changed since it was vendored`);
  }
});
