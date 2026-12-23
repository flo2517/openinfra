// CR17: an incoherent or absent network row shows its slot and lease only, never the record.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { meshRowCells } from '../src/mesh-row.js';

const membership = {
  consumer: '11'.repeat(32),
  networkTag: '22'.repeat(32),
  slot: 0,
  wgPublicKey: '33'.repeat(32),
  deposit: 10n,
};

test('a coherent row shows the record: consumer, key and deposit', () => {
  const cells = meshRowCells({ slot: 0, leaseId: 7n, status: 'ok', membership });
  assert.deepEqual(cells, ['0', '7', 'occupé', '11'.repeat(32), '33'.repeat(32), '10']);
});

test('a coherent row without a published key says so', () => {
  const cells = meshRowCells({ slot: 1, leaseId: 8n, status: 'ok', membership: { ...membership, wgPublicKey: null } });
  assert.equal(cells[4], 'pas encore publiée');
});

test('an incoherent row hides consumer, key and deposit', () => {
  const cells = meshRowCells({ slot: 2, leaseId: 9n, status: 'incohérent', membership });
  assert.deepEqual(cells, ['2', '9', 'incohérent (non affiché)', '', '', '']);
});

test('an absent row hides the figures too', () => {
  const cells = meshRowCells({ slot: 3, leaseId: 10n, status: 'absent', membership: null });
  assert.deepEqual(cells, ['3', '10', 'absent de la chaîne', '', '', '']);
});
