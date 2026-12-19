// ADR-014 Amendment 1 / ADR-063 test 1: the console keeps no signing key in
// browser storage. This runs auth.js against a recording fake DOM and fake
// Web Storage and asserts, from what auth.js actually does:
//
//   1. a legacy `openinfra_wallet_key` JWK in localStorage is kept until the
//      person saves it as a seed file or discards it, and is then REMOVED;
//      an unreadable entry is removed at once; nothing is ever written to
//      localStorage;
//   2. a full challenge + login flow writes only the session key, its expiry
//      and the PUBLIC account to sessionStorage -- nothing key-shaped;
//   3. the page generates no key (crypto.subtle is never called);
//   4. the legacy seed is offered for a one-time download.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const assetsDir = process.argv[2];
if (!assetsDir) {
  console.error('usage: node auth_storage_harness.js <assets-dir>');
  process.exit(2);
}
const source = fs.readFileSync(path.join(assetsDir, 'auth.js'), 'utf8');

function b64url(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeStorage(initial = {}) {
  const data = new Map(Object.entries(initial));
  const writes = [];
  return {
    data, writes,
    getItem: key => (data.has(key) ? data.get(key) : null),
    setItem(key, value) { writes.push([key, String(value)]); data.set(key, String(value)); },
    removeItem(key) { data.delete(key); },
  };
}

// Mirrors the `hidden` attributes in index.html.
const INITIALLY_HIDDEN = new Set(['auth-legacy', 'auth-sign-step', 'auth-login-message', 'auth-logged-in']);

function makeDocument() {
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) {
      const listeners = {};
      elements.set(id, {
        id, hidden: INITIALLY_HIDDEN.has(id), textContent: '', value: '',
        addEventListener: (type, fn) => { listeners[type] = fn; },
        click: () => listeners.click && listeners.click(),
        append() {}, remove() {},
      });
    }
    return elements.get(id);
  };
  return {
    elements, get,
    getElementById: get,
    createElement: () => ({ click() { this.clicked = true; }, remove() {}, append() {} }),
    body: { append() {} },
  };
}

async function settle() {
  for (let i = 0; i < 10; i++) await new Promise(resolve => setImmediate(resolve));
}

async function run({ legacy, malformed = false, action = 'download' }) {
  const seed = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1));
  const pub = Buffer.from(Array.from({ length: 32 }, (_, i) => 0xa0 + i));
  const localStorage = makeStorage(malformed ? { openinfra_wallet_key: '{not json' } : legacy ? {
    openinfra_wallet_key: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: b64url(seed), x: b64url(pub), key_ops: ['sign'] }),
  } : {});
  const sessionStorage = makeStorage();
  const document = makeDocument();
  let subtleTouched = false;
  const subtle = new Proxy({}, { get() { subtleTouched = true; return () => { throw new Error('crypto.subtle used'); }; } });
  const blobs = [];

  const fetches = [];
  const fetchStub = async (url, options = {}) => {
    fetches.push([url, options]);
    if (url.endsWith('/challenge')) {
      return { ok: true, status: 200, json: async () => ({ challenge_id: 'cid-1', nonce: 'ab'.repeat(32), expires_at: '2099-01-01T00:00:00Z' }) };
    }
    return { ok: true, status: 200, json: async () => ({ session_key: 'sess-key', expires_at: '2099-01-01T00:00:00Z' }) };
  };

  const window = {
    openinfraApiUrl: p => 'http://api.test' + p,
    crypto: { subtle },
  };
  const context = vm.createContext({
    window, document, localStorage, sessionStorage,
    crypto: { subtle },
    fetch: fetchStub,
    console, TextEncoder, Promise, JSON, Date, Number, Uint8Array, Error, Blob: class { constructor(parts) { blobs.push(parts); } },
    URL: { createObjectURL: () => 'blob:x', revokeObjectURL() {} },
    atob: s => Buffer.from(s, 'base64').toString('binary'),
    setTimeout, clearTimeout,
  });
  new vm.Script(source, { filename: 'auth.js' }).runInContext(context);
  await settle();

  // --- migration ---------------------------------------------------------
  assert.deepStrictEqual(localStorage.writes, [], 'nothing may ever be written to localStorage');
  assert.strictEqual(document.get('auth-legacy').hidden, !(legacy || malformed), 'the migration notice shows exactly when a legacy entry existed');
  if (malformed) {
    assert.strictEqual(localStorage.getItem('openinfra_wallet_key'), null, 'an unreadable entry is removed at once');
  } else if (legacy) {
    assert.notStrictEqual(localStorage.getItem('openinfra_wallet_key'), null, 'the legacy key is kept until the person chooses');
    assert.strictEqual(document.get('auth-legacy-account').textContent, pub.toString('hex'));
    assert.ok(/perdue d\u00e9finitivement/.test(fs.readFileSync(path.join(assetsDir, 'index.html'), 'utf8')), 'the page tells the person discarding loses the key');
    assert.strictEqual(blobs.length, 0, 'nothing is exported before the person asks');
    if (action === 'download') {
      document.get('auth-legacy-download').click();
      await settle();
      assert.strictEqual(blobs.length, 1, 'the legacy seed is offered for download');
      assert.deepStrictEqual(Buffer.from(blobs[0][0]), seed, 'the downloaded file is the 32-byte seed');
      document.get('auth-legacy-download').click();
      await settle();
      assert.strictEqual(blobs.length, 1, 'a second click must not re-export the key');
    } else {
      document.get('auth-legacy-discard').click();
      await settle();
      assert.strictEqual(blobs.length, 0, 'discarding exports nothing');
    }
    assert.strictEqual(localStorage.getItem('openinfra_wallet_key'), null, 'the key is removed once the person has chosen');
  }

  // --- login flow --------------------------------------------------------
  document.get('auth-request-challenge').click();
  await settle();
  assert.strictEqual(document.get('auth-nonce').textContent, 'ab'.repeat(32));
  document.get('auth-account-input').value = 'cd'.repeat(32);
  document.get('auth-scheme').value = '0';
  document.get('auth-signature').value = 'ef'.repeat(64);
  document.get('auth-connect').click();
  await settle();

  const loginCall = fetches.find(([url]) => url.endsWith('/login'));
  assert.ok(loginCall, 'login request sent');
  const body = JSON.parse(loginCall[1].body);
  assert.deepStrictEqual(body, { challenge_id: 'cid-1', account: 'cd'.repeat(32), scheme: 0, signature: 'ef'.repeat(64) });

  assert.deepStrictEqual(localStorage.writes, [], 'login must not write to localStorage');
  const written = sessionStorage.writes.map(([key]) => key).sort();
  assert.deepStrictEqual(written, ['openinfra_session_account', 'openinfra_session_expiry', 'openinfra_session_key']);
  for (const [, value] of sessionStorage.writes) {
    assert.ok(!/"d"\s*:|"kty"|BEGIN .*PRIVATE/.test(value), 'no key material in sessionStorage');
  }
  assert.strictEqual(subtleTouched, false, 'the page must not use crypto.subtle: it generates and holds no key');

  // A malformed signature is refused client-side and never sent.
  const before = fetches.length;
  document.get('auth-request-challenge').click();
  await settle();
  document.get('auth-signature').value = 'zz';
  document.get('auth-connect').click();
  await settle();
  assert.strictEqual(fetches.filter(([url]) => url.endsWith('/login')).length, 1, 'a malformed signature must not reach the server');
  assert.ok(document.get('auth-login-message').textContent.length > 0 && !document.get('auth-login-message').hidden);
  void before;
}

(async () => {
  await run({ legacy: true, action: 'download' });
  await run({ legacy: true, action: 'discard' });
  await run({ legacy: false });
  await run({ legacy: false, malformed: true });
  console.log('ok: no signing key written to browser storage; legacy key removed on save or discard');
})().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
