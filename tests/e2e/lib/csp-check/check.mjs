// ADR-037 §11(e): a real browser loads a released page from a gateway and
// checks that its Content-Security-Policy <meta> blocks a foreign script and a
// foreign connection, and that the page's own CSP is in force. Run by
// tests/e2e/suites/40-content-addressed-frontend.sh inside the pinned
// Playwright image. Exit 0 only when every check passes.
import { chromium } from 'playwright-core';

const url = process.argv[2];
if (!url) {
  console.error('usage: check.mjs <release index.html URL>');
  process.exit(2);
}

const foreignScript = 'https://evil.example.invalid/x.js';
const foreignConnect = 'https://evil.example.invalid/beacon';
const browser = await chromium.launch({ args: ['--no-sandbox'] });
let failures = [];
try {
  const page = await browser.newPage();
  await page.addInitScript(() => {
    window.__violations = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__violations.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  await page.goto(url, { waitUntil: 'load' });

  // The page's CSP must be in force: its <meta> tag is present.
  const hasCsp = await page.evaluate(() => {
    const m = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return m ? m.getAttribute('content') : null;
  });
  if (!hasCsp || !hasCsp.includes("script-src 'self'")) {
    failures.push(`the page carries no script-src 'self' CSP meta (got: ${hasCsp})`);
  }

  // A foreign script must not run: the script element is blocked by script-src.
  await page.evaluate((src) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = () => { window.__foreignScriptRan = true; };
    document.head.appendChild(s);
  }, foreignScript);
  // A foreign connection must be refused by connect-src.
  await page.evaluate(async (dst) => {
    try {
      await fetch(dst);
      window.__connect = 'allowed';
    } catch (e) {
      window.__connect = 'blocked';
    }
  }, foreignConnect);
  await page.waitForTimeout(1500);

  const result = await page.evaluate(() => ({
    scriptRan: window.__foreignScriptRan === true,
    connect: window.__connect,
    violations: window.__violations,
  }));
  if (result.scriptRan) failures.push('a foreign script ran under the page CSP');
  if (result.connect !== 'blocked') failures.push(`a foreign connection was ${result.connect}, want blocked`);
  if (!result.violations.some((v) => v.startsWith('script-src') && v.includes('evil.example.invalid'))) {
    failures.push(`no script-src violation was reported for the foreign script (violations: ${JSON.stringify(result.violations)})`);
  }
  if (!result.violations.some((v) => v.startsWith('connect-src') && v.includes('evil.example.invalid'))) {
    failures.push(`no connect-src violation was reported for the foreign connection (violations: ${JSON.stringify(result.violations)})`);
  }
  console.log(JSON.stringify({ url, csp: hasCsp, result }));
} finally {
  await browser.close();
}
if (failures.length > 0) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log('ADR-037 §11(e): the page CSP blocks a foreign script and a foreign connection in a real browser');
