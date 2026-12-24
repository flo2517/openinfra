// ADR-037 §10: the dashboard's service worker keeps the static shell usable
// offline. A real browser loads the dashboard once (so the worker installs and
// takes control), cuts the network, reloads, and must still get the shell.
// Run by tests/e2e/suites/40-content-addressed-frontend.sh inside the pinned
// Playwright image. Exit 0 only when every check passes.
//
// The cache name is not written here: the suite reads CACHE_NAME from the
// dashboard's sw.js and passes it in, so a version bump there is checked too.
// Each run also seeds an older shell cache before the worker first installs,
// and checks that the worker's activation deletes it.
import { chromium } from 'playwright-core';

const url = process.argv[2];
const cacheName = process.argv[3];
if (!url || !cacheName) {
  console.error('usage: check.mjs <dashboard URL, e.g. http://127.0.0.1:8080/dashboard/> <current cache name, from sw.js>');
  process.exit(2);
}
// An older version's cache, seeded for the check. The worker's activation must
// delete it; any name other than the current one would do.
const staleName = 'openinfra-dashboard-shell-v1';
if (staleName === cacheName) {
  console.error(`usage: the current cache name is ${cacheName}, which is the stale fixture; pick a new fixture name`);
  process.exit(2);
}
const browser = await chromium.launch({ args: ['--no-sandbox'] });
const failures = [];
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  // Seed the older cache from a same-origin page that has no worker, so that
  // nothing has activated yet when the cache exists.
  await page.goto(new URL('/__offline-check-seed', url).href, { waitUntil: 'load' });
  await page.evaluate(async (name) => {
    const cache = await caches.open(name);
    await cache.put('/stale-shell', new Response('an older release of the shell'));
  }, staleName);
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

  // Activation must delete the older cache and leave the current one.
  // Polled from here: a promise returned to waitForFunction is not awaited.
  let staleGone = false;
  for (let waited = 0; waited < 15000 && !staleGone; waited += 250) {
    staleGone = !(await page.evaluate(() => caches.keys())).includes(staleName);
    if (!staleGone) await new Promise((resolve) => setTimeout(resolve, 250));
  }
  if (!staleGone) failures.push(`the older cache ${staleName} survived the worker's activation`);

  // The shell must be in the cache before the network is cut.
  const cached = await page.evaluate(async (name) => {
    if (!(await caches.has(name))) return null;
    const cache = await caches.open(name);
    return (await cache.keys()).map((r) => new URL(r.url).pathname);
  }, cacheName);
  if (cached === null) {
    failures.push(`the cache ${cacheName} named in sw.js does not exist`);
  } else {
    for (const needed of ['/dashboard/', '/dashboard/index.html', '/dashboard/app.js', '/dashboard/style.css']) {
      if (!cached.includes(needed)) failures.push(`the shell cache lacks ${needed} (have: ${cached.join(', ')})`);
    }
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
