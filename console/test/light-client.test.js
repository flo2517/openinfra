// smoldot 3.x gives no response callback: addChain ignores jsonRpcCallback, and
// replies only come out of nextJsonRpcResponse(). A console that passes the callback
// sends every request into the void and times out, which is what the live check
// showed. This guard keeps the pull loop in place.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(here, '..', 'src', 'light-client.js'), 'utf8');

test('the light client pulls smoldot replies with nextJsonRpcResponse', () => {
  assert.match(source, /\.nextJsonRpcResponse\(\)/);
});

test('the light client does not pass a jsonRpcCallback to addChain (smoldot 3.x ignores it)', () => {
  const code = source.replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(code, /jsonRpcCallback/);
});
