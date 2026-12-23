import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateDeployForm, summarize, preview, decodeScheduleWorkload } from '../src/deploy-preview.js';
import { encodeScheduleWorkload } from '../vendor/tenant-sdk/browser.js';

const GOOD = {
  specHashHex: '11'.repeat(32),
  profile: 1,
  cpuMillicores: '2000',
  ramMB: '4096',
  storageGB: '10',
  zone: 'eu-1',
  minReputationBps: '5000',
  requiresVM: false,
  durationBlocks: '100',
  locators: ['mbox://a'],
};

test('a valid form becomes ScheduleParams with numbers and bigints', () => {
  const result = validateDeployForm(GOOD);
  assert.equal(result.ok, true);
  assert.equal(result.params.cpuMillicores, 2000);
  assert.equal(result.params.ramMB, 4096n);
  assert.equal(result.params.durationBlocks, 100);
});

test('every bad field is reported, not just the first', () => {
  const result = validateDeployForm({ ...GOOD, specHashHex: 'zz', cpuMillicores: '0', minReputationBps: '20000', locators: ['a', 'b', 'c'] });
  assert.equal(result.ok, false);
  assert.equal(result.errors.length, 4);
});

test('an over-long locator is refused before any encoder runs', () => {
  const result = validateDeployForm({ ...GOOD, locators: ['x'.repeat(129)] });
  assert.equal(result.ok, false);
  assert.match(result.errors[0], /128 octets/);
});

test('negative or non-numeric sizes are refused', () => {
  assert.equal(validateDeployForm({ ...GOOD, ramMB: '-1' }).ok, false);
  assert.equal(validateDeployForm({ ...GOOD, storageGB: 'dix' }).ok, false);
});

test('the summary states every argument in plain terms', () => {
  const lines = summarize(validateDeployForm(GOOD).params);
  assert.equal(lines[0], 'Appel : Scheduling::schedule_workload');
  assert.ok(lines.includes('CPU : 2000 millicores'));
  assert.ok(lines.includes('Localisateurs de livraison : mbox://a'));
});

test('preview passes the validated params to the injected encoder and refuses bytes that do not decode', () => {
  let seen = null;
  const fakeEncoder = (params) => {
    seen = params;
    return new Uint8Array([0x13, 0x00, 0xff]);
  };
  const result = preview(GOOD, fakeEncoder);
  assert.equal(result.ok, false);
  assert.equal(seen.ramMB, 4096n);
});

test('preview never calls the encoder for an invalid form', () => {
  let called = false;
  const result = preview({ ...GOOD, cpuMillicores: '0' }, () => {
    called = true;
    return new Uint8Array();
  });
  assert.equal(result.ok, false);
  assert.equal(called, false);
});

// CR5: a value that does not fit its wire width is refused, never truncated.
test('the four wrap-around values from the review are refused', () => {
  const cases = [
    { cpuMillicores: '4294968296' },
    { ramMB: (2n ** 64n + 512n).toString() },
    { storageGB: (2n ** 64n + 10n).toString() },
    { durationBlocks: '4294967396' },
  ];
  for (const override of cases) {
    const result = validateDeployForm({ ...GOOD, ...override });
    assert.equal(result.ok, false, JSON.stringify(override));
  }
});

test('the largest values of each width are accepted', () => {
  const result = validateDeployForm({
    ...GOOD,
    cpuMillicores: '4294967295',
    ramMB: (2n ** 64n - 1n).toString(),
    storageGB: (2n ** 64n - 1n).toString(),
    durationBlocks: '4294967295',
  });
  assert.equal(result.ok, true);
  assert.equal(result.params.cpuMillicores, 4294967295);
  assert.equal(result.params.ramMB, 2n ** 64n - 1n);
});

test('a zone longer than the runtime bound is refused', () => {
  const result = validateDeployForm({ ...GOOD, zone: 'z'.repeat(65) });
  assert.equal(result.ok, false);
  const ok = validateDeployForm({ ...GOOD, zone: 'z'.repeat(64) });
  assert.equal(ok.ok, true);
});

test('preview never calls the encoder for a wrapped value', () => {
  let called = false;
  const result = preview({ ...GOOD, cpuMillicores: '4294968296' }, () => { called = true; return new Uint8Array(); });
  assert.equal(result.ok, false);
  assert.equal(called, false);
});

// CR5: the summary is built from the decoded bytes, and a call that does not
// decode back to the form is refused.
test('the summary is built from the decoded bytes of the real encoder', () => {
  const form = { ...GOOD, locators: ['mbox://a', 'mbox://b'], zone: 'eu-1' };
  const result = preview(form, encodeScheduleWorkload);
  assert.equal(result.ok, true);
  const decoded = decodeScheduleWorkload(encodeScheduleWorkload(validateDeployForm(form).params));
  assert.deepEqual(result.summary, summarize(decoded));
  assert.ok(result.summary.includes('CPU : 2000 millicores'));
  assert.ok(result.summary.includes('Localisateurs de livraison : mbox://a, mbox://b'));
});

test('a call whose bytes differ from the form is refused, not shown', () => {
  const wrong = (params) => encodeScheduleWorkload({ ...params, cpuMillicores: params.cpuMillicores + 1 });
  const result = preview(GOOD, wrong);
  assert.equal(result.ok, false);
  assert.equal(result.summary, undefined);
});

test('a call that asks for a GPU the form did not ask for is refused', () => {
  const wrong = (params) => encodeScheduleWorkload({ ...params, gpuCount: 1 });
  assert.equal(preview(GOOD, wrong).ok, false);
  assert.ok(preview(GOOD, encodeScheduleWorkload).summary.includes('GPU : 0'));
});

test('a truncated or padded call does not decode', () => {
  const bytes = encodeScheduleWorkload(validateDeployForm(GOOD).params);
  assert.throws(() => decodeScheduleWorkload(bytes.subarray(0, bytes.length - 1)));
  const padded = new Uint8Array([...bytes, 0]);
  assert.throws(() => decodeScheduleWorkload(padded));
});

test('a profile above one byte is refused', () => {
  assert.equal(validateDeployForm({ ...GOOD, profile: 256 }).ok, false);
  assert.equal(validateDeployForm({ ...GOOD, profile: 255 }).ok, true);
});

// CR12: the decoder refuses a spec version other than 2 and a boolean other than 0 or 1.
test('the decoder refuses a wrong spec version and a non-boolean VM byte', () => {
  const bytes = encodeScheduleWorkload(validateDeployForm(GOOD).params);
  // pallet(1) call(1) hash(32) profile(1) cpu(4) ram(8) storage(8) gpu(1), then the zone:
  // compact length (1 byte for a short zone) and its bytes, then minRep(2), VM(1), duration(4), spec(1).
  const zoneLen = new TextEncoder().encode(GOOD.zone).length;
  const vmIndex = 1 + 1 + 32 + 1 + 4 + 8 + 8 + 1 + 1 + zoneLen + 2;
  const specIndex = vmIndex + 1 + 4;
  const badVm = new Uint8Array(bytes); badVm[vmIndex] = 2;
  assert.throws(() => decodeScheduleWorkload(badVm), /booléen/);
  const badSpec = new Uint8Array(bytes); badSpec[specIndex] = 3;
  assert.throws(() => decodeScheduleWorkload(badSpec), /version/);
  assert.equal(decodeScheduleWorkload(bytes).requiresVM, false);
});
