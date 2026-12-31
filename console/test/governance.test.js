// Governance history (spec 41): decoders and the pinned reader, checked against the
// control plane's reference vectors (testdata/governance-history.json, copied here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  readGovernance, governanceStage, decodeGovernanceProposal, decodeEndedProposal,
  proposalKey, endedKey, endedCountKey, GOVERNANCE_SPEC, clearsGovernance, governanceSupported,
} from '../src/governance.js';
import { hexToBytes } from '../src/scale.js';

const vectors = JSON.parse(readFileSync(
  fileURLToPath(new URL('./fixtures/governance-history.json', import.meta.url)), 'utf8'));

// A fake pinned rpc over the vector map: keys paged by prefix, values by key.
function fakeRpc(specVersion, map = vectors) {
  return async (method, params) => {
    if (method === 'state_getRuntimeVersion') return { specVersion };
    if (method === 'state_getStorage') return map[params[0]] ?? null;
    if (method === 'state_getKeysPaged') {
      const [prefix, count, start] = params;
      const keys = Object.keys(map).filter((k) => k.startsWith(prefix)).sort();
      const from = start ? keys.indexOf(start) + 1 : 0;
      return keys.slice(from, from + count);
    }
    throw new Error(`unexpected ${method}`);
  };
}

test('live proposals decode with the reference stages and vote counts', async () => {
  const history = await readGovernance(fakeRpc(GOVERNANCE_SPEC), 10000);
  assert.equal(history.status, 'ok');
  assert.deepEqual(history.live.map((p) => [p.id, p.stage, p.votes.length]), [
    [11, 'timelocked', 3],
    [10, 'voting-or-closed', 2],
    [8, 'outdated', 0],
  ]);
});

test('ended proposals are newest first, with outcomes and the total', async () => {
  const { ended, endedTotal, truncated } = await readGovernance(fakeRpc(GOVERNANCE_SPEC), 10000);
  assert.equal(truncated, false);
  assert.equal(endedTotal, 302);
  const row = (e) => [e.proposalId, e.outcome, e.error, e.asRoot];
  assert.deepEqual(ended.map(row), [
    [7, 'outdated', '', false],
    [6, 'expired', '', false],
    [5, 'expired', '', false],
    [4, 'failed', 'Token.Frozen', false],
    [3, 'failed', 'BadOrigin', false],
    [2, 'failed', 'Module(pallet 21, erreur 18)', false],
    [1, 'executed', '', true],
    [0, 'executed', '', false],
  ]);
  assert.equal(ended[1].approvals, 1);
  assert.equal(ended[1].rejections, 2);
});

test('a spec below 41 says the history is not available', async () => {
  const history = await readGovernance(fakeRpc(38), 10000);
  assert.deepEqual(history, { status: 'unavailable', specVersion: 38 });
});

test('a truncated or padded proposal is refused, never shown in part', () => {
  const bytes = hexToBytes(vectors[proposalKey(11)]);
  assert.throws(() => decodeGovernanceProposal(bytes.slice(0, bytes.length - 1)));
  const padded = new Uint8Array(bytes.length + 1);
  padded.set(bytes);
  assert.throws(() => decodeGovernanceProposal(padded));
});

test('an unknown ended outcome is refused', () => {
  const bytes = hexToBytes(vectors[endedKey(true, 0)]);
  const bad = Uint8Array.from(bytes);
  bad[38] = 9; // outcome byte: 4 (id) + 2 (index) + 32 (hash)
  assert.throws(() => decodeEndedProposal(bad, true), /issue/);
});

test('the stage rules: approved proposals move through timelock and expiry', () => {
  const approved = { approved: true, executableAt: 50, expiresAt: 80 };
  assert.equal(governanceStage(approved, { stale: false, block: 10 }), 'timelocked');
  assert.equal(governanceStage(approved, { stale: false, block: 60 }), 'executable');
  assert.equal(governanceStage(approved, { stale: false, block: 79 }), 'closed');
  assert.equal(governanceStage({ approved: false }, { stale: false, block: 1 }), 'voting-or-closed');
  assert.equal(governanceStage(approved, { stale: true, block: 10 }), 'outdated');
});

test('storage keys match the reference keys', () => {
  assert.ok(vectors[proposalKey(11)]);
  assert.ok(vectors[endedKey(true, 4)]);
  assert.ok(vectors[endedCountKey(true)]);
});

// CR22: rows read on a verified version go as soon as the chain is a version the page does not read, or unknown.
test('the governance rows are cleared on any version the page does not read, and when the version is unknown', () => {
  assert.equal(clearsGovernance(GOVERNANCE_SPEC), false);
  assert.equal(clearsGovernance(42), false);
  assert.equal(clearsGovernance(43), false);
  assert.equal(clearsGovernance(44), false);
  assert.equal(clearsGovernance(45), false);
  assert.equal(clearsGovernance(46), false);
  assert.equal(clearsGovernance(47), false);
  assert.equal(clearsGovernance(48), false);
  assert.equal(clearsGovernance(49), false);
  assert.equal(clearsGovernance(50), false);
  assert.equal(clearsGovernance(38), true);
  assert.equal(clearsGovernance(51), true, 'an unverified version is not read');
  assert.equal(clearsGovernance(null), true);
});

// The page reads a version only when the pallet exists there and the shared verified list names it.
test('governance is supported on the verified versions from the pallet on', () => {
  assert.equal(governanceSupported(38), false);
  assert.equal(governanceSupported(40), false);
  assert.equal(governanceSupported(GOVERNANCE_SPEC), true);
  assert.equal(governanceSupported(42), true);
  assert.equal(governanceSupported(43), true);
  assert.equal(governanceSupported(44), true);
  assert.equal(governanceSupported(45), true);
  assert.equal(governanceSupported(46), true);
  assert.equal(governanceSupported(47), true);
  assert.equal(governanceSupported(48), true);
  assert.equal(governanceSupported(49), true);
  assert.equal(governanceSupported(50), true);
  assert.equal(governanceSupported(51), false, 'a later version is admitted only once the shared list names it');
  assert.equal(governanceSupported(undefined), false);
});
