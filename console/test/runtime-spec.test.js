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

// CR3: a version that is not in the list is reported as unverified, so the page
// says when an older runtime leaves the list and shows no figures for it.
test('a runtime version that has left the verified list is reported unverified', async () => {
  const { checkRuntime } = await import('../src/verified-runtime.js');
  const rpc = async () => ({ specVersion: 26 });
  const runtime = await checkRuntime(rpc);
  assert.equal(runtime.verified, false);
});
