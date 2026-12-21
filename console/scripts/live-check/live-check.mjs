#!/usr/bin/env node
// Headless check for the console's live catalogue: opens the page, waits until
// the light client has listed at least one provider offer, and fails otherwise.
// Usage (inside the pinned Playwright image): node live-check.mjs http://127.0.0.1:PORT/index.html
// The package is playwright-core, pinned exactly in package.json and package-lock.json
// and installed with `npm ci` inside the container. Its version must match the image tag.
import { chromium } from 'playwright-core';

const url = process.argv[2];
if (!url) {
  console.error('usage: node live-check.mjs <page-url>');
  process.exit(2);
}

// The image ships the browsers (PLAYWRIGHT_BROWSERS_PATH); no executablePath needed.
const launchOptions = { headless: true, args: ['--no-sandbox'] };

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
