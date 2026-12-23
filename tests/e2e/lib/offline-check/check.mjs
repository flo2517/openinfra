// ADR-037 §10: the dashboard's service worker keeps the static shell usable
// offline. A real browser loads the dashboard once (so the worker installs and
// takes control), cuts the network, reloads, and must still get the shell.
// Run by tests/e2e/suites/40-content-addressed-frontend.sh inside the pinned
// Playwright image. Exit 0 only when every check passes.
import { chromium } from 'playwright-core';

const url = process.argv[2];
if (!url) {
  console.error('usage: check.mjs <dashboard URL, e.g. http://127.0.0.1:8080/dashboard/>');
  process.exit(2);
}
const cacheName = 'openinfra-dashboard-shell-v1';
const browser = await chromium.launch({ args: ['--no-sandbox'] });
const failures = [];
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(url, { waitUntil: 'load' });
  const title = await page.title();
  if (!title) failures.push('the dashboard has no title before going offline');

  // First load installs the worker; a reload lets it control the page.
  // `ready` never settles when no worker is registered, so bound it.
  const registered = await page.evaluate(() => Promise.race([
    navigator.serviceWorker.ready.then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 10000)),
  ]));
  if (!registered) failures.push('no service worker is registered for the dashboard');
  await page.reload({ waitUntil: 'load' });
  await page.waitForFunction(() => !!navigator.serviceWorker.controller, null, { timeout: 15000 })
    .catch(() => failures.push('the service worker never took control of the dashboard'));

  // The shell must be in the cache before the network is cut.
  const cached = await page.evaluate(async (name) => {
    const cache = await caches.open(name);
    return (await cache.keys()).map((r) => new URL(r.url).pathname);
  }, cacheName);
  for (const needed of ['/dashboard/', '/dashboard/index.html', '/dashboard/app.js', '/dashboard/style.css']) {
    if (!cached.includes(needed)) failures.push(`the shell cache lacks ${needed} (have: ${cached.join(', ')})`);
  }

  // Offline: the shell must still load and render.
  await context.setOffline(true);
  const response = await page.reload({ waitUntil: 'load' }).catch((e) => {
    failures.push(`the offline reload failed: ${e.message}`);
    return null;
  });
  if (response && response.status() !== 200) failures.push(`the offline reload returned HTTP ${response.status()}`);
  const shell = await page.evaluate(() => ({
    title: document.title,
    sheets: document.styleSheets.length,
    scripts: Array.from(document.scripts).map((s) => s.getAttribute('src')).filter(Boolean),
    bodyText: document.body ? document.body.innerText.trim().length : 0,
  }));
  if (shell.title !== title) failures.push(`the offline title is "${shell.title}", want "${title}"`);
  if (shell.sheets < 1) failures.push('the offline page has no stylesheet');
  if (shell.bodyText < 1) failures.push('the offline page renders no text');
  if (shell.scripts.length < 1) failures.push('the offline page references no script');
} catch (e) {
  failures.push(`the offline check stopped: ${e.message.split('\n')[0]}`);
} finally {
  await browser.close();
}
if (failures.length) {
  for (const f of failures) console.error(`FAIL: ${f}`);
  process.exit(1);
}
console.log('offline shell check passed: the dashboard loads from its service-worker cache with the network cut');
