import { test } from 'node:test';
import assert from 'node:assert/strict';
import { gpuLabel } from '../src/gpu-label.js';

const enc = (s) => new TextEncoder().encode(s);

test('an offer with no GPU reads as none', () => {
  assert.equal(gpuLabel({ gpuCount: 0, gpuClass: new Uint8Array() }), 'aucun');
});

test('the count and the class are shown', () => {
  assert.equal(gpuLabel({ gpuCount: 2, gpuClass: enc('a100') }), '2 GPU (a100)');
  assert.equal(gpuLabel({ gpuCount: 1, gpuClass: new Uint8Array() }), '1 GPU');
});

test('a class with a line break or a bidi override is escaped', () => {
  assert.equal(gpuLabel({ gpuCount: 1, gpuClass: enc('a\nb') }), '1 GPU (a\\u{000A}b)');
  assert.equal(gpuLabel({ gpuCount: 1, gpuClass: enc('\u202Ex') }), '1 GPU (\\u{202E}x)');
});
