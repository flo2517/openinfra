import { test } from 'node:test';
import assert from 'node:assert/strict';
import { describeStatus, parseFinalizedHeader, DEFAULT_MAX_AGE_MS } from '../src/chain-status.js';

test('parses a hex finalized header number', () => {
  assert.deepEqual(parseFinalizedHeader({ number: '0x2a' }), { number: 42 });
});

test('rejects malformed finalized headers instead of inventing a head', () => {
  for (const bad of [null, 'x', {}, { number: 42 }, { number: '0xZZ' }, { number: '0x' }, { number: '0x' + 'f'.repeat(16) }]) {
    assert.equal(parseFinalizedHeader(bad), null, JSON.stringify(bad));
  }
});

test('reports connecting before any head, with the light-client source', () => {
  const status = describeStatus(null, 1_000);
  assert.equal(status.state, 'connecting');
  assert.equal(status.source, 'light-client');
  assert.equal(status.number, undefined);
});

test('reports a recent head as live', () => {
  const status = describeStatus({ number: 7, seenAtMs: 1_000 }, 1_000 + 5_000);
  assert.equal(status.state, 'live');
  assert.equal(status.number, 7);
});

test('reports an old head as stale, never as success', () => {
  const status = describeStatus({ number: 7, seenAtMs: 0 }, DEFAULT_MAX_AGE_MS + 1);
  assert.equal(status.state, 'stale');
  assert.equal(status.number, 7);
  assert.match(status.text, /périmée/);
});
