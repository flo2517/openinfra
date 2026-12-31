// The decoders' field order and types must match the layout generated from the
// runtime metadata (sdk/metadata/storage-layout.json, checked by CI). The verified
// spec_version list must match the layout's runtime_spec_version.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { VERIFIED_SPEC_VERSIONS } from '../src/verified-runtime.js';

const repo = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const layout = JSON.parse(readFileSync(join(repo, 'sdk', 'metadata', 'storage-layout.json'), 'utf8'));
const fieldsOf = (item) => layout.storage[item].fields.map((f) => `${f.name}:${f.type}`);

test('ResourceOffer matches the decoder', () => {
  assert.deepEqual(fieldsOf('ResourceMarket.Offers'), [
    'cpu:u32', 'ram:u64', 'storage:u64', 'capabilities:BoundedVec', 'zone:BoundedVec', 'virtualization_capable:bool',
    'gpu_count:u8', 'gpu_class:BoundedVec',
  ]);
});

test('CapacityCommitment matches the decoder', () => {
  assert.deepEqual(fieldsOf('ResourceMarket.Committed'), ['cpu:u32', 'ram:u64', 'storage:u64']);
});

test('Lease matches the lease decoder, with u32 block numbers', () => {
  assert.deepEqual(fieldsOf('Lease.Leases'), [
    'provider:AccountId32', 'consumer:AccountId32', 'resource_hash:[u8; 32]', 'start:u32', 'end:u32', 'state:LeaseState',
  ]);
});

test('the console copies the runtime bounds the layout reports', () => {
  assert.equal(layout.constants['ResourceMarket.MaxCapabilitiesLen'], 256);
  assert.equal(layout.constants['ResourceMarket.MaxZoneLen'], 64);
});

test('the verified spec_version list contains the layout runtime version', () => {
  assert.ok(VERIFIED_SPEC_VERSIONS.includes(layout.runtime_spec_version));
});
