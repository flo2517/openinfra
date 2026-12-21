#!/usr/bin/env node
// Headless check for the console's live catalogue: opens the page, waits until
// the light client has listed at least one provider offer, and fails otherwise.
// Usage: node live-check.mjs http://127.0.0.1:PORT/index.html
// Needs the Playwright install that is pre-installed on the container (or NODE_PATH
// pointing at a global `playwright`). Launches the pinned Chromium if present.
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const url = process.argv[2];
if (!url) {
  console.error('usage: node live-check.mjs <page-url>');
  process.exit(2);
}

const launchOptions = { headless: true, args: ['--no-sandbox'] };
try {
  require('node:fs').accessSync('/opt/pw-browsers/chromium');
  launchOptions.executablePath = '/opt/pw-browsers/chromium';
} catch {
  // use Playwright's own browser
}

const browser = await chromium.launch(launchOptions);
try {
  const page = await browser.newPage();
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await page.goto(url);
  await page.waitForSelector('#catalogue-body tr', { timeout: 180_000 }).catch(() => {});
  const rows = await page.locator('#catalogue-body tr').count();
  const status = await page.textContent('#status');
  const state = await page.getAttribute('#status', 'data-state');
  const catalogue = await page.textContent('#catalogue-status');
  console.log(`status: ${state}: ${status}`);
  console.log(`catalogue: ${catalogue}`);
  console.log(`rows: ${rows}`);
  if (pageErrors.length) console.log('page errors: ' + pageErrors.join(' | '));
  if (rows < 1) {
    console.error('FAIL: no provider offer appeared in the catalogue');
    process.exit(1);
  }
  if (state === 'error' || pageErrors.length) {
    console.error('FAIL: the page reported an error');
    process.exit(1);
  }
  const firstRow = await page.locator('#catalogue-body tr').first().textContent();
  console.log('PASS: first offer: ' + firstRow);
} finally {
  await browser.close();
}
