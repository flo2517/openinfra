// CR18: only the newest read of a view may write to the page; an older answer is dropped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createReadGuard } from '../src/read-guard.js';

test('a read that is overtaken by a newer submit is no longer the latest', () => {
  const guard = createReadGuard();
  const first = guard.begin();
  const second = guard.begin();
  assert.equal(guard.isLatest(first), false);
  assert.equal(guard.isLatest(second), true);
});

test('a single read stays the latest until the next submit', () => {
  const guard = createReadGuard();
  const only = guard.begin();
  assert.equal(guard.isLatest(only), true);
  guard.begin();
  assert.equal(guard.isLatest(only), false);
});

test('each view has its own guard', () => {
  const mesh = createReadGuard();
  const queue = createReadGuard();
  const meshRead = mesh.begin();
  queue.begin();
  assert.equal(mesh.isLatest(meshRead), true);
});
