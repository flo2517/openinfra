#!/usr/bin/env node
// Checks that the vendored SDK copy in vendor/tenant-sdk is byte-identical to a
// build of the SDK's browser modules (ADR-062, ADR-063 §7). Pass the SDK's build
// output, e.g. sdk/typescript/dist/src, after `npm run build` in sdk/typescript.
// Exits 1 on any difference or missing file.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const vendor = join(here, '..', 'vendor', 'tenant-sdk');
const FILES = ['browser.js', 'bytes.js', 'scale.js', 'calls.js', 'generated/calls.generated.js'];

const sdkDist = process.argv[2];
if (!sdkDist) {
  console.error('usage: node scripts/check-sdk-vendor.mjs <sdk/typescript/dist/src>');
  process.exit(2);
}
let drift = 0;
for (const file of FILES) {
  const vendored = readFileSync(join(vendor, file));
  let built;
  try {
    built = readFileSync(join(sdkDist, file));
  } catch {
    console.error(`missing in the SDK build: ${file}`);
    drift++;
    continue;
  }
  if (!vendored.equals(built)) {
    console.error(`differs from the SDK build: ${file}`);
    drift++;
  }
}
if (drift) process.exit(1);
console.log(`vendor/tenant-sdk matches the SDK build (${FILES.length} files)`);
