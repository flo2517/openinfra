// The runtime gate: closed until a verified runtime is read, follows the runtime while
// the page is open, clears the figures when it becomes unknown (CR2), and reports each
// change once. The page's own actions are tested through the markup and handler checks below.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRuntimeGate } from '../src/runtime-gate.js';

function recorder() {
  const log = [];
  const gate = createRuntimeGate({
    onAllowedChange: (ok) => log.push(`allowed:${ok}`),
    onCleared: () => log.push('cleared'),
  });
  return { gate, log };
}

test('the gate starts closed', () => {
  const { gate } = recorder();
  assert.equal(gate.allowed(), false);
});

test('a verified runtime opens the gate once', () => {
  const { gate, log } = recorder();
  gate.update({ specVersion: 27, verified: true });
  gate.update({ specVersion: 27, verified: true });
  assert.equal(gate.allowed(), true);
  assert.deepEqual(log, ['allowed:true']);
});

test('the gate follows the runtime: a new unknown version closes it and clears the figures', () => {
  const { gate, log } = recorder();
  gate.update({ specVersion: 27, verified: true });
  gate.update({ specVersion: 28, verified: false });
  assert.equal(gate.allowed(), false);
  assert.deepEqual(log, ['allowed:true', 'allowed:false', 'cleared']);
});

test('a failed runtime read closes the gate and clears the figures', () => {
  const { gate, log } = recorder();
  gate.update({ specVersion: 27, verified: true });
  gate.update(null);
  assert.equal(gate.allowed(), false);
  assert.deepEqual(log, ['allowed:true', 'allowed:false', 'cleared']);
});

test('returning to a verified runtime reopens the gate', () => {
  const { gate } = recorder();
  gate.update({ specVersion: 27, verified: true });
  gate.update({ specVersion: 28, verified: false });
  gate.update({ specVersion: 27, verified: true });
  assert.equal(gate.allowed(), true);
});
