#!/usr/bin/env node
// Container entry point for the live check (ADR-063). Runs inside the pinned
// Playwright image, so the host needs only bash and Docker. It:
//   1. checks the dev node answers system_health,
//   2. writes the dev node's bootnode into the chain spec copied from the host,
//   3. writes config/bootnodes.json and runs the network sync,
//   4. serves the console copy on loopback,
//   5. opens the page in Chromium and requires at least one provider offer.
// Usage: node run.mjs <work-dir> <serve-port> <ws-port> <identity>
// The work dir holds console/ (a copy) and chain-spec-raw.json (from the host).
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, extname, normalize } from 'node:path';
import { spawnSync } from 'node:child_process';
import { chromium } from 'playwright-core';

const [workDir, servePortArg, wsPortArg, identity] = process.argv.slice(2);
if (!workDir || !servePortArg || !wsPortArg || !identity) {
  console.error('usage: node run.mjs <work-dir> <serve-port> <ws-port> <node-identity>');
  process.exit(2);
}
const servePort = Number(servePortArg);
const wsPort = Number(wsPortArg);
const consoleDir = join(workDir, 'console');
const fail = (message) => {
  console.error('FAIL: ' + message);
  process.exit(1);
};

// 1. The node answers system_health (RPC on loopback, published by the dev stack).
const rpcUrl = 'http://127.0.0.1:9944';
console.log(`check: RPC (HTTP) ${rpcUrl}, boot node ws://127.0.0.1:${wsPort}, page http://127.0.0.1:${servePort}`);
const health = await fetch(rpcUrl, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'system_health', params: [] }),
}).catch((error) => fail(`the dev node does not answer system_health at ${rpcUrl}: ${error.cause?.message || error.message}`));
const healthBody = await health.text();
console.log(`check: system_health HTTP ${health.status}: ${healthBody}`);
if (!health.ok) fail('system_health returned HTTP ' + health.status);

// 2. The chain spec: the node's raw spec with the dev node as its one boot node.
const raw = JSON.parse(readFileSync(join(workDir, 'chain-spec-raw.json'), 'utf8'));
const bootNode = `/ip4/127.0.0.1/tcp/${wsPort}/ws/p2p/${identity}`;
if (!/^\/ip4\/127\.0\.0\.1\/tcp\/\d+\/ws\/p2p\/[1-9A-HJ-NP-Za-km-z]+$/.test(bootNode)) fail('bad boot node multiaddr');
raw.bootNodes = [bootNode];
writeFileSync(join(consoleDir, 'chain-spec.json'), JSON.stringify(raw));

// 3. The one bootnode the page may dial, and the files generated from it.
writeFileSync(join(consoleDir, 'config', 'bootnodes.json'), JSON.stringify([`ws://127.0.0.1:${wsPort}`]) + '\n');
const sync = spawnSync('node', [join(consoleDir, 'scripts', 'sync-network.mjs')], { encoding: 'utf8' });
if (sync.status !== 0) fail('network sync failed: ' + (sync.stderr || sync.stdout));

// 4. Static server for the console copy, on loopback only.
const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.json': 'application/json', '.css': 'text/css', '.wasm': 'application/wasm' };
const server = createServer((request, response) => {
  const path = request.url.split('?')[0];
  const file = join(consoleDir, normalize(path === '/' ? '/index.html' : path));
  if (!file.startsWith(consoleDir) || !existsSync(file)) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream' });
  response.end(readFileSync(file));
});
await new Promise((resolve) => server.listen(servePort, '127.0.0.1', resolve));

// 5. The browser check.
const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
let exitCode = 1;
try {
  const page = await browser.newPage();
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  // Raw socket probe from the same browser and network: a ws refusal, a timeout or an
  // open socket each mean something different, and smoldot hides them all.
  await page.goto(`http://127.0.0.1:${servePort}/index.html`);
  const probe = await page.evaluate(
    (url) =>
      new Promise((resolve) => {
        const socket = new WebSocket(url);
        const timer = setTimeout(() => { socket.close(); resolve('no open/close within 10 s'); }, 10_000);
        socket.onopen = () => { clearTimeout(timer); socket.close(); resolve('open'); };
        socket.onerror = () => { clearTimeout(timer); resolve('error event (refused, TLS or origin)'); };
        socket.onclose = (event) => { clearTimeout(timer); resolve(`closed code ${event.code}`); };
      }),
    `ws://127.0.0.1:${wsPort}`,
  );
  console.log(`check: raw WebSocket probe ws://127.0.0.1:${wsPort}: ${probe}`);
  await page.waitForSelector('#catalogue-body tr', { timeout: 180_000 }).catch(() => {});
  const rows = await page.locator('#catalogue-body tr').count();
  const state = await page.getAttribute('#status', 'data-state');
  console.log(`status: ${state}: ${await page.textContent('#status')}`);
  console.log(`catalogue: ${await page.textContent('#catalogue-status')}`);
  console.log(`rows: ${rows}`);
  if (pageErrors.length) console.log('page errors: ' + pageErrors.join(' | '));
  const diagnostics = (await page.evaluate(() => window.openinfraDiagnostics || [])).slice(-60);
  console.log(`smoldot and console log (last ${diagnostics.length}):`);
  for (const line of diagnostics) console.log('  ' + line);
  if (rows < 1) console.error('FAIL: no provider offer appeared in the catalogue');
  else if (state === 'error' || pageErrors.length) console.error('FAIL: the page reported an error');
  else {
    console.log('PASS: first offer: ' + (await page.locator('#catalogue-body tr').first().textContent()));
    exitCode = 0;
  }
  // Two more checks on the same page, each proving one stage C0 page on the stack:
  // the deploy preview prepares a call and shows it (never signs), and the lease page
  // answers for a lease id, with a status or the detail, never an empty result.
  const checks = [];
  if (exitCode === 0) {
    await page.fill('#deploy-form [name=specHashHex]', 'ab'.repeat(32));
    await page.fill('#deploy-form [name=cpuMillicores]', '1000');
    await page.fill('#deploy-form [name=ramMB]', '512');
    await page.fill('#deploy-form [name=storageGB]', '1');
    await page.fill('#deploy-form [name=durationBlocks]', '100');
    await page.click('#deploy-form button[type=submit]');
    const call = (await page.textContent('#deploy-call')).trim();
    const errorsHidden = await page.getAttribute('#deploy-errors', 'hidden');
    const callOk = /^(0x)?[0-9a-f]{20,}$/i.test(call) && errorsHidden !== null;
    checks.push(['deploy preview', callOk, callOk ? 'call ' + call.slice(0, 24) + '…' : 'no call shown (call: "' + call + '")']);

    await page.fill('#lease-form [name=leaseId]', '1');
    await page.click('#lease-form button[type=submit]');
    await page.waitForFunction(() => document.getElementById('lease-status').textContent.trim() !== 'Lecture en cours…', null, { timeout: 60_000 }).catch(() => {});
    const leaseStatus = (await page.textContent('#lease-status')).trim();
    const leaseDetailShown = (await page.getAttribute('#lease-detail', 'hidden')) === null;
    const leaseOk = leaseDetailShown || leaseStatus.length > 0 && !/Lecture en cours/.test(leaseStatus);
    checks.push(['lease detail', leaseOk, leaseDetailShown ? 'detail shown' : 'status: ' + leaseStatus]);
    for (const [name, ok, detail] of checks) console.log(`${ok ? 'PASS' : 'FAIL'}: ${name}: ${detail}`);
    if (checks.some(([, ok]) => !ok)) exitCode = 1;
  }
} finally {
  await browser.close();
  server.close();
}
process.exit(exitCode);
