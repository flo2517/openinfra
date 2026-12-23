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

const [workDir, servePortArg, wsPortArg, identity, recordsPath] = process.argv.slice(2);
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

// 3b. Test seam, in the served COPY only (never in the repository): every RPC the page makes
// goes through window.__ocRequest, so the mid-read check can delay a read and change the
// runtime the page sees. The default forwards the call unchanged.
const appPath = join(consoleDir, 'app.js');
const appSource = readFileSync(appPath, 'utf8');
const rpcNeedle = 'connection.request(method, params)';
const rpcSites = appSource.split(rpcNeedle).length - 1;
if (rpcSites < 1) fail('the served copy has no RPC call site to hook');
writeFileSync(appPath, appSource.split(rpcNeedle).join('window.__ocRequest(method, params, connection)'));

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
  await page.addInitScript(() => {
    window.__ocSlowStorage = false;
    window.__ocSlowSeen = false;
    window.__ocLie = false;
    window.__ocLog = [];
    window.__ocHeldReturned = false;
    window.__ocRequest = async (method, params, connection) => {
      const t0 = Date.now();
      const entry = method + ' ' + (window.__ocLie ? '(lie)' : '');
      try {
        // The mid-read case: the first storage read after the flag is returned to the page 15 s
        // late; in that time the runtime reports a spec_version the page does not verify.
        if (window.__ocSlowStorage && method === 'state_getStorage') {
          window.__ocSlowStorage = false;
          window.__ocSlowSeen = true;
          window.__ocLie = true;
          // The answer is read at once (a pinned block may expire while the page waits), and
          // only its return to the page is held.
          const answer = await connection.request(method, params);
          await new Promise((resolve) => setTimeout(resolve, 15_000));
          window.__ocLog.push('held storage read returned after ' + (Date.now() - t0) + ' ms');
          window.__ocHeldReturned = true;
          return answer;
        }
        if (window.__ocLie && method === 'state_getRuntimeVersion') {
          const version = await connection.request(method, params);
          return { ...version, specVersion: 999 };
        }
        return await connection.request(method, params);
      } catch (error) {
        window.__ocLog.push(entry + ' failed: ' + error.message);
        throw error;
      } finally {
        if (method !== 'state_getStorage' || window.__ocSlowSeen) window.__ocLog.push(entry + ' ' + (Date.now() - t0) + ' ms');
      }
    };
  });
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
    // Pages that read a chain record, checked against the values the caller read from the
    // chain (records file: queue, bucket and network, each optional). Only the newest read is
    // shown by the page, so each check waits for its own status line.
    const records = recordsPath ? JSON.parse(readFileSync(recordsPath, 'utf8')) : {};
    const settle = (id) => page.waitForFunction((sel) => {
      const el = document.getElementById(sel);
      return el && el.textContent.trim() !== 'Lecture en cours…';
    }, id, { timeout: 60_000 }).catch(() => {});
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    if (records.queue) {
      // The record was submitted just before this check; it reads at the finalized head, so
      // the page is asked again (up to about 3 min) until it shows the record or time runs out (up to about 3 min: a record is read at the finalized head, which lags the best head).
      const q = records.queue;
      const expected = { commitment: q.commitment, version: String(q.version), retired: q.retired ? 'oui' : 'non' };
      let shown = {};
      let ok = false;
      for (let attempt = 0; attempt < 60 && !ok; attempt++) {
        await page.fill('#queue-form [name=owner]', q.owner);
        await page.fill('#queue-form [name=queue]', q.id);
        await page.click('#queue-form button[type=submit]');
        await settle('queue-status');
        shown = {
          commitment: (await page.textContent('#queue-commitment')).trim(),
          version: (await page.textContent('#queue-version')).trim(),
          retired: (await page.textContent('#queue-retired')).trim(),
        };
        ok = same(shown, expected);
        if (!ok) await page.waitForTimeout(3000);
      }
      const queueStatus = (await page.textContent('#queue-status')).trim();
      checks.push(['queue record', ok, ok ? `commitment ${shown.commitment.slice(0, 16)}…, version ${shown.version}` : `page ${JSON.stringify(shown)} (status "${queueStatus}") vs chain ${JSON.stringify(expected)}`]);
    }
    if (records.bucket) {
      const b = records.bucket;
      await page.fill('#bucket-form [name=owner]', b.owner);
      await page.fill('#bucket-form [name=bucket]', b.bucket);
      await page.click('#bucket-form button[type=submit]');
      await settle('bucket-status');
      const shown = {
        sequence: (await page.textContent('#bucket-sequence')).trim(),
        holders: (await page.textContent('#bucket-holders')).split(', ').length,
        updated: (await page.textContent('#bucket-updated')).trim(),
        deposit: (await page.textContent('#bucket-deposit')).trim(),
      };
      const expected = { sequence: String(b.sequence), holders: b.holders, updated: String(b.updatedAt), deposit: String(b.deposit) };
      const ok = same(shown, expected);
      checks.push(['bucket pointer', ok, ok ? `sequence ${shown.sequence}, ${shown.holders} détenteur(s)` : `page ${JSON.stringify(shown)} vs chain ${JSON.stringify(expected)}`]);
    }
    if (records.network) {
      const n = records.network;
      await page.fill('#mesh-form [name=tenant]', n.owner);
      await page.fill('#mesh-form [name=tag]', n.tag);
      await page.click('#mesh-form button[type=submit]');
      await settle('mesh-status');
      const statusText = (await page.textContent('#mesh-status')).trim();
      const rows = await page.locator('#mesh-body tr').count();
      const ok = statusText.startsWith(`${n.slots} créneau(x), ${n.members} bail(s)`) && rows === n.members;
      checks.push(['private network', ok, ok ? `${n.slots} créneau(x), ${rows} ligne(s)` : `page "${statusText}", ${rows} ligne(s) vs chain ${n.slots} créneau(x), ${n.members} bail(s)`]);
    }
    if (records.queue) {
      // A read that is still in flight when the runtime stops being verified must not show its
      // record. The queue read is held; meanwhile the runtime reports an unverified version.
      const q = records.queue;
      await page.evaluate(() => { window.__ocSlowStorage = true; window.__ocSlowSeen = false; });
      await page.fill('#queue-form [name=owner]', q.owner);
      await page.fill('#queue-form [name=queue]', q.id);
      await page.click('#queue-form button[type=submit]');
      await page.waitForTimeout(2_000);
      console.log('mid-read: after submit: status "' + (await page.textContent('#queue-status')).trim() + '", slow read seen: ' + (await page.evaluate(() => window.__ocSlowSeen)));
      await page.waitForFunction(() => window.__ocSlowSeen, null, { timeout: 60_000 }).catch(() => {});
      console.log('mid-read: slow read seen: ' + (await page.evaluate(() => window.__ocSlowSeen)));
      // The held read returns after 15 s; the page then writes its status. Wait for that write.
      // Judge only after the held read has been released (it is returned 15 s after its answer).
      await page.waitForFunction(() => window.__ocHeldReturned === true, null, { timeout: 90_000 }).catch(() => {});
      console.log('mid-read: held read released to the page: ' + (await page.evaluate(() => window.__ocHeldReturned === true)));
      await page.waitForFunction(() => document.getElementById('queue-status').textContent.trim() !== '', null, { timeout: 60_000 }).catch(() => {});
      await page.waitForTimeout(3_000);
      console.log('mid-read: status after the held read returned: "' + (await page.textContent('#queue-status')).trim() + '"');
      console.log('mid-read: page RPC log: ' + JSON.stringify((await page.evaluate(() => window.__ocLog)).slice(-12)));
      const midStatus = (await page.textContent('#queue-status')).trim();
      const midDetailHidden = (await page.getAttribute('#queue-detail', 'hidden')) !== null;
      const midCommitment = (await page.textContent('#queue-commitment')).trim();
      const midOk = midDetailHidden && midCommitment === '' && /Runtime non vérifié/.test(midStatus);
      checks.push(['runtime stops mid-read', midOk, midOk ? 'the record was not shown: ' + midStatus : `detail hidden ${midDetailHidden}, commitment "${midCommitment}", status "${midStatus}"`]);
      // Afterwards the runtime is verified again: a new read must work although the held one may
      // still be pending. The record is asked for again, up to about 2 minutes, for the gate to reopen.
      await page.evaluate(() => { window.__ocLie = false; });
      let again = '';
      for (let attempt = 0; attempt < 40 && !again.includes(q.commitment.slice(0, 16)); attempt++) {
        await page.fill('#queue-form [name=owner]', q.owner);
        await page.fill('#queue-form [name=queue]', q.id);
        await page.click('#queue-form button[type=submit]');
        await settle('queue-status');
        again = (await page.textContent('#queue-commitment')).trim();
        if (!again.includes(q.commitment.slice(0, 16))) await page.waitForTimeout(3000);
      }
      const afterOk = again === q.commitment;
      checks.push(['read after the runtime is verified again', afterOk, afterOk ? 'record shown again' : `commitment "${again}", status "${(await page.textContent('#queue-status')).trim()}"`]);
    }
    for (const [name, ok, detail] of checks) console.log(`${ok ? 'PASS' : 'FAIL'}: ${name}: ${detail}`);
    if (checks.some(([, ok]) => !ok)) exitCode = 1;
  }
} finally {
  await browser.close();
  server.close();
}
process.exit(exitCode);
