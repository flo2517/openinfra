// ADR-063 §7 / test 9 for the console: attacker-controlled values are rendered
// with textContent only. Same forbidden sinks as the Control Plane dashboard guard.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const forbidden = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function'];

function listFiles(dir) {
  return readdirSync(dir).flatMap((name) => {
    if (name === 'node_modules' || name === 'test') return [];
    const path = join(dir, name);
    return statSync(path).isDirectory() ? listFiles(path) : [path];
  }).filter((p) => ['.js', '.html'].includes(extname(p)));
}

test('console sources contain no unsafe DOM sinks', () => {
  const files = listFiles(root);
  assert.ok(files.length > 0, 'no console sources found');
  for (const file of files) {
    const lines = readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, index) => {
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*') || trimmed.startsWith('<!--')) return;
      for (const sink of forbidden) {
        assert.ok(!line.includes(sink), `${file}:${index + 1} uses ${sink}`);
      }
    });
  }
});
