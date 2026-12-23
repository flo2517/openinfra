// The console's verified spec list must include the runtime's spec_version in the repo
// (sdk/metadata/runtime-version.json, checked by CI against the runtime source).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERIFIED_SPEC_VERSIONS } from '../src/verified-runtime.js';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

test('the console verifies the runtime spec_version the repo declares', () => {
  const runtime = JSON.parse(readFileSync(join(repo, 'sdk', 'metadata', 'runtime-version.json'), 'utf8'));
  assert.ok(
    VERIFIED_SPEC_VERSIONS.includes(runtime.spec_version),
    `runtime spec_version ${runtime.spec_version} is not in the console's verified list [${VERIFIED_SPEC_VERSIONS}]`,
  );
});
