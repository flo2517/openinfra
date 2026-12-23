// Golden vectors were produced with an independent SCALE encoder (Python struct
// packing), not with this decoder, so the test checks the decoder against the layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hexToBytes } from '../src/scale.js';
import { decodeResourceOffer, decodeCapacityCommitment, availableCapacity } from '../src/resource-market.js';

const BOUNDS = { maxCapabilitiesLen: 16, maxZoneLen: 8, maxGpuClassLen: 8 };
// cpu=4, ram=16, storage=500, capabilities=[1,2], zone="eu1", virtualization_capable=true,
// gpu_count=2, gpu_class="a100"
const OFFER_HEX = '040000001000000000000000f4010000000000000801020c65753101021061313030';
// cpu=1, ram=4, storage=100
const COMMIT_HEX = '0100000004000000000000006400000000000000';

test('decodes a golden ResourceOffer', () => {
  const offer = decodeResourceOffer(hexToBytes(OFFER_HEX), BOUNDS);
  assert.equal(offer.cpu, 4);
  assert.equal(offer.ram, 16n);
  assert.equal(offer.storage, 500n);
  assert.deepEqual([...offer.capabilities], [1, 2]);
  assert.equal(new TextDecoder().decode(offer.zone), 'eu1');
  assert.equal(offer.virtualizationCapable, true);
  assert.equal(offer.gpuCount, 2);
  assert.equal(new TextDecoder().decode(offer.gpuClass), 'a100');
});

test('decodes a golden CapacityCommitment and the available capacity', () => {
  const offer = decodeResourceOffer(hexToBytes(OFFER_HEX), BOUNDS);
  const committed = decodeCapacityCommitment(hexToBytes(COMMIT_HEX));
  assert.deepEqual(committed, { cpu: 1, ram: 4n, storage: 100n });
  assert.deepEqual(availableCapacity(offer, committed), { cpu: 3, ram: 12n, storage: 400n });
});

test('refuses a truncated offer instead of returning a partial value', () => {
  assert.throws(() => decodeResourceOffer(hexToBytes(OFFER_HEX.slice(0, -4)), BOUNDS), /truncated/);
});

test('refuses an offer in the layout before spec 38, which has no GPU fields', () => {
  const before = OFFER_HEX.slice(0, -'021061313030'.length);
  assert.throws(() => decodeResourceOffer(hexToBytes(before), BOUNDS), /truncated/);
});

test('refuses trailing bytes', () => {
  assert.throws(() => decodeCapacityCommitment(hexToBytes(COMMIT_HEX + '00')), /trailing/);
});

test('refuses a vector longer than the pallet bound', () => {
  assert.throws(() => decodeResourceOffer(hexToBytes(OFFER_HEX), { ...BOUNDS, maxCapabilitiesLen: 1 }), /exceeds bound/);
});

test('refuses a bool byte other than 0 or 1', () => {
  const bad = OFFER_HEX.replace('6575310102', '6575310202');
  assert.throws(() => decodeResourceOffer(hexToBytes(bad), BOUNDS), /bool/);
});

test('available capacity is null when a commitment exceeds the offer', () => {
  assert.equal(availableCapacity({ cpu: 1, ram: 1n, storage: 1n }, { cpu: 2, ram: 0n, storage: 0n }), null);
});
