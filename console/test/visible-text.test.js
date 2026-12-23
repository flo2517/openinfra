import { test } from 'node:test';
import assert from 'node:assert/strict';
import { visibleText } from '../src/visible-text.js';
import { summarize, validateDeployForm } from '../src/deploy-preview.js';

test('line breaks and bidi overrides are shown as escapes', () => {
  assert.equal(visibleText('eu\nAppel'), 'eu\\u{000A}Appel');
  assert.equal(visibleText('a\u202Eb'), 'a\\u{202E}b');
  assert.equal(visibleText('\u2066x\u2069'), '\\u{2066}x\\u{2069}');
  assert.equal(visibleText('eu-1'), 'eu-1');
  assert.equal(visibleText('é€'), 'é€');
});

test('a zone with a line break cannot add a summary line', () => {
  const form = {
    specHashHex: '11'.repeat(32), profile: 1, cpuMillicores: '2000', ramMB: '4096', storageGB: '10',
    zone: 'eu\nAppel : faux', minReputationBps: '5000', requiresVM: false, durationBlocks: '100', locators: [],
  };
  const validated = validateDeployForm(form);
  assert.equal(validated.ok, true);
  const lines = summarize(validated.params);
  assert.equal(lines.length, 11);
  assert.ok(lines.some((line) => line === 'Zone : eu\\u{000A}Appel : faux'));
});

// CR15: zero-width characters are escaped as well.
test('zero-width characters are shown as escapes', () => {
  assert.equal(visibleText('a\u200Bb'), 'a\\u{200B}b');
  assert.equal(visibleText('a\uFEFFb'), 'a\\u{FEFF}b');
  assert.equal(visibleText('a\u2060b'), 'a\\u{2060}b');
});
