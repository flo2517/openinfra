// CR1: every action that decodes chain data starts disabled, and its handler refuses
// while the gate is closed. Checked on the markup and on the handler source, since the
// page itself needs a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, '..', 'index.html'), 'utf8');
const app = readFileSync(join(here, '..', 'app.js'), 'utf8');

test('the lease and deploy buttons start disabled in the markup', () => {
  for (const form of ['lease-form', 'deploy-form']) {
    const start = html.indexOf(`<form id="${form}"`);
    const end = html.indexOf('</form>', start);
    const button = html.slice(start, end).match(/<button[^>]*>/)[0];
    assert.match(button, /\sdisabled[\s>]/, `${form} button starts enabled`);
  }
});

test('the lease handler refuses while the gate is closed', () => {
  const handler = app.slice(app.indexOf('function wireLeaseDetail'), app.indexOf('function wireDeployPreview'));
  assert.match(handler, /if \(!gate\.allowed\(\)\)/);
});

test('the deploy handler refuses while the gate is closed', () => {
  const handler = app.slice(app.indexOf('function wireDeployPreview'));
  assert.match(handler, /if \(!gate\.allowed\(\)\)/);
});

test('the catalogue refresh refuses while the gate is closed', () => {
  const refresh = app.slice(app.indexOf('const refreshCatalogue'), app.indexOf('const checkGate'));
  assert.match(refresh, /if \(!gate\.allowed\(\)\) return;/);
});

// CR10 and CR4: the reads re-check the gate after their await, the catalogue and the
// lease read at the pinned finalized block, and a new finalized head re-checks the gate.
test('reads are pinned to the finalized block and re-checked after each await', () => {
  assert.match(app, /pinFinalized\(/);
  assert.match(app, /if \(!gate\.allowed\(\)\) return;\n\s+renderCatalogue/);
  assert.match(app, /const lease = await readLease\(rpc, leaseId\);\n\s+\/\/ CR10[\s\S]*?if \(!gate\.allowed\(\)\)/);
  assert.match(app, /tick\(\);\n\s+checkGate\(\);/);
});

// CR13 and CR14: each runtime check is numbered and an older answer is dropped; the
// catalogue reads the version at the same pinned block before it lists providers.
test('runtime answers are numbered and the version is read at the figures\' block', () => {
  assert.match(app, /const seq = \+\+checkSeq;/);
  assert.match(app, /if \(seq < appliedSeq\) return;/);
  assert.match(app, /const runtime = await checkRuntime\(rpc\);\n\s+if \(!runtime\.verified \|\| !gate\.allowed\(\)\) return;/);
});

// CR14b and CR15b: the lease read checks the version at its pinned block, and the
// light client's error text is shown escaped.
test('the lease read checks the version at its block and the client error is escaped', () => {
  assert.match(app, /\/\/ CR14b[\s\S]*?checkRuntime\(rpc\)[\s\S]*?readLease\(rpc, leaseId\)/);
  assert.match(app, /'Erreur du client léger : ' \+ visibleText\(message\)/);
});
