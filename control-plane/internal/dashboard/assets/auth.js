// ADR-014 (Amendment 1): wallet-based dashboard login, signed OUTSIDE the
// browser. This page holds no signing key: not in localStorage, not in
// sessionStorage, not in IndexedDB, not in memory beyond a single login.
// A script running in this origin (an XSS, a malicious dependency) must
// find nothing it can sign with (ADR-063 §2-§3, ADR-043's threat model).
//
// The flow: ask the Control Plane for a challenge, sign the displayed
// message with a key the person controls (tenantctl login-sign today; a
// wallet extension later), paste the account and signature back. The page
// only relays the signature -- it never produces one.
//
// What it does keep, on purpose: the short-lived session key the login
// returns (sessionStorage, cleared with the tab, expires on its own) and
// the PUBLIC account it belongs to. Neither can sign anything.
//
// Migration: earlier versions generated an extractable Ed25519 key and
// wrote it to localStorage as a JWK. That entry is the person's identity, so
// initialise() does not destroy it silently: it stays until the person
// either saves it as a 32-byte seed file (the format `tenantctl --wallet`
// reads) or explicitly discards it, and is removed the moment they do either.
// Until then it is still readable by scripts in this origin, which the notice
// says. The page never writes a key to storage, only deletes this one. An
// entry that cannot be read as a key is removed immediately: there is
// nothing in it to save.
//
// Everything below is wrapped in an IIFE because classic <script>s share
// one global lexical environment: a top-level `const` here collides with
// the same name in app.js, and a collision is not a warning -- it is a
// redeclaration SyntaxError that stops the *other* script from running at
// all. That outage happened (this file's `$` versus app.js's) and was
// invisible to every server-side test. Function scope makes it
// impossible; assets_browser_harness.js keeps it that way.
(() => {
const $ = id => document.getElementById(id);

// The pre-Amendment-1 private-key entry. Only ever READ and REMOVED here.
const LEGACY_KEY_STORAGE = 'openinfra_wallet_key';
const SESSION_KEY_STORAGE = 'openinfra_session_key';
const SESSION_EXPIRY_STORAGE = 'openinfra_session_expiry';
const SESSION_ACCOUNT_STORAGE = 'openinfra_session_account'; // public key only
const HEX_ACCOUNT = /^[0-9a-f]{64}$/;
const HEX_SIGNATURE = /^[0-9a-f]{128}$/;
const LOGIN_DOMAIN = new TextEncoder().encode('openinfra-dashboard-login-v1\0');

function toHex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function fromHex(hexString) {
  const out = new Uint8Array(hexString.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hexString.substr(i * 2, 2), 16);
  return out;
}

function fromBase64Url(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < out.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// readLegacyKey returns the pre-Amendment-1 key still sitting in localStorage
// as { seed, accountHex }, or null if there is none (or it is unreadable, in
// which case the entry is removed here: nothing in it is worth keeping).
// It never writes. The seed is returned only for the one-time save.
function readLegacyKey() {
  let stored;
  try {
    stored = localStorage.getItem(LEGACY_KEY_STORAGE);
  } catch (error) {
    return null; // storage blocked
  }
  if (!stored) return null;
  try {
    const jwk = JSON.parse(stored);
    const seed = fromBase64Url(jwk.d);
    const publicKey = fromBase64Url(jwk.x);
    if (seed.length === 32 && publicKey.length === 32) return { seed, accountHex: toHex(publicKey) };
  } catch (error) {
    // fall through: unreadable
  }
  removeLegacyKey();
  return { seed: null, accountHex: null };
}

function removeLegacyKey() {
  try {
    localStorage.removeItem(LEGACY_KEY_STORAGE);
  } catch (error) {
    // nothing more we can do
  }
}

// Tiny render helpers every panel script needs (tenant.js, operator.js).
// Shared here rather than each declaring its own copy (found in review:
// tenant.js's and operator.js's row()/warn() were byte-for-byte
// duplicates) -- auth.js is the one file guaranteed to load, and run,
// before either (see index.html's <script> order), matching the same
// "one explicit window-level surface" pattern window.openinfraSession
// already establishes just below. Generic DOM utilities living in
// auth.js reads a little odd by name; they're here because this is the
// first-loaded shared file, not because they're auth-related.
window.openinfraDashboard = {
  // Builds one <tr> from an ordered list of cell values -- every panel's
  // table rows are plain text cells, never markup, so textContent (not
  // innerHTML) is the only assignment used.
  row(values) {
    const tr = document.createElement('tr');
    for (const value of values) {
      const td = document.createElement('td');
      td.textContent = value;
      tr.append(td);
    }
    return tr;
  },
  // Shows or clears a panel's inline warning/error element. Toggling
  // `hidden` (not display/visibility) matches this dashboard's existing
  // CSS convention for conditionally-rendered elements.
  warn(id, message) {
    const element = document.getElementById(id);
    element.hidden = !message;
    element.textContent = message || '';
  },
};

// The session bridge other asset scripts read. Each script is now
// function-scoped (see the IIFE note above), so this one explicit
// window-level surface is how the operator panel learns there is a
// session at all -- deliberately narrower than exporting the whole
// module: a reader gets the key and a change notification, nothing that
// would let it mint, mutate, or extend one.
//
// Sharing the sessionStorage key name across files instead would put the
// same magic string in two places and let them drift apart silently.
const sessionListeners = [];
window.openinfraSession = {
  // Returns null for an absent OR expired session, so a caller never has
  // to re-derive the expiry rule (and cannot forget to).
  key() {
    const key = sessionStorage.getItem(SESSION_KEY_STORAGE);
    const expiry = sessionStorage.getItem(SESSION_EXPIRY_STORAGE);
    if (!key || !expiry || new Date(expiry) <= new Date()) return null;
    return key;
  },
  onChange(listener) {
    sessionListeners.push(listener);
  },
};

function announceSession() {
  for (const listener of sessionListeners) {
    // One listener throwing must not stop the others from being told.
    try {
      listener();
    } catch (error) {
      console.error('session listener failed', error);
    }
  }
}

function renderLoggedIn(account, expiresAt) {
  $('auth-logged-out').hidden = true;
  $('auth-logged-in').hidden = false;
  $('auth-connected-account').textContent = account;
  $('auth-session-expiry').textContent = new Date(expiresAt).toLocaleString();
  $('auth-issued-key').hidden = true;
  showLoginMessage('');
}

function renderLoggedOut() {
  $('auth-logged-out').hidden = false;
  $('auth-logged-in').hidden = true;
}

function showLoginMessage(text) {
  const el = $('auth-login-message');
  el.hidden = !text;
  el.textContent = text || '';
}

function showAuthMessage(text) {
  const el = $('auth-issued-key');
  el.hidden = false;
  el.textContent = text;
}

// The challenge currently on screen. Public data only (the server's own
// nonce); the signature that answers it is made elsewhere.
let pendingChallenge = null;

async function requestChallenge() {
  // ADR-037 §2: routed through openinfraApiUrl (config.js) so a
  // gateway-served copy of this bundle calls the real, canonical API
  // origin instead of whatever gateway happens to be serving it.
  const response = await fetch(window.openinfraApiUrl('/api/v1/auth/challenge'), { method: 'POST' });
  if (!response.ok) throw new Error(`challenge request failed: HTTP ${response.status}`);
  const challenge = await response.json();
  if (!/^[0-9a-f]+$/.test(challenge.nonce || '')) throw new Error('the challenge nonce is not hex');
  pendingChallenge = challenge;
  showLoginMessage('');
  $('auth-nonce').textContent = challenge.nonce;
  $('auth-expires').textContent = new Date(challenge.expires_at).toLocaleTimeString();
  $('auth-sign-step').hidden = false;
  $('auth-signature').value = '';
}

async function submitSignature() {
  if (!pendingChallenge) throw new Error('demandez d\u2019abord un d\u00e9fi');
  const account = $('auth-account-input').value.trim().toLowerCase();
  const signature = $('auth-signature').value.trim().toLowerCase().replace(/^0x/, '');
  const scheme = Number($('auth-scheme').value);
  if (!HEX_ACCOUNT.test(account.replace(/^0x/, ''))) throw new Error('le compte doit \u00eatre une cl\u00e9 publique de 32 octets en hexad\u00e9cimal (64 caract\u00e8res)');
  if (!HEX_SIGNATURE.test(signature)) throw new Error('la signature doit faire 64 octets en hexad\u00e9cimal (128 caract\u00e8res)');
  if (scheme !== 0 && scheme !== 1) throw new Error('sch\u00e9ma de signature inconnu');
  const accountHex = account.replace(/^0x/, '');

  const loginResponse = await fetch(window.openinfraApiUrl('/api/v1/auth/login'), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      challenge_id: pendingChallenge.challenge_id,
      account: accountHex,
      scheme, // 0 = Ed25519, 1 = Sr25519 (both verified server-side, ADR-014 §3)
      signature,
    }),
  });
  // A challenge is single-use whatever the outcome: drop it either way so
  // the next attempt starts from a fresh one.
  pendingChallenge = null;
  $('auth-sign-step').hidden = true;
  if (!loginResponse.ok) throw new Error(`login failed: HTTP ${loginResponse.status}`);
  const session = await loginResponse.json();
  sessionStorage.setItem(SESSION_KEY_STORAGE, session.session_key);
  sessionStorage.setItem(SESSION_EXPIRY_STORAGE, session.expires_at);
  sessionStorage.setItem(SESSION_ACCOUNT_STORAGE, accountHex);
  $('auth-signature').value = '';
  renderLoggedIn(accountHex, session.expires_at);
  announceSession();
}

function logout() {
  sessionStorage.removeItem(SESSION_KEY_STORAGE);
  sessionStorage.removeItem(SESSION_EXPIRY_STORAGE);
  sessionStorage.removeItem(SESSION_ACCOUNT_STORAGE);
  renderLoggedOut();
  announceSession();
}

async function issueAPIKey() {
  const sessionKey = sessionStorage.getItem(SESSION_KEY_STORAGE);
  if (!sessionKey) return;
  const response = await fetch(window.openinfraApiUrl('/api/v1/auth/api-keys'), {
    method: 'POST',
    headers: { authorization: 'Bearer ' + sessionKey },
  });
  if (!response.ok) {
    showAuthMessage(`Échec de la génération de la clé (HTTP ${response.status}).`);
    return;
  }
  const issued = await response.json();
  showAuthMessage('Nouvelle clé API (affichée une seule fois -- copiez-la maintenant) : ' + issued.api_key);
}

// offerLegacySeed shows the migration notice for a person whose browser
// still holds the old key. Nothing is deleted until they choose: saving the
// seed to a file removes the key from the browser, and so does discarding.
function offerLegacySeed(legacy) {
  $('auth-legacy').hidden = false;
  if (!legacy.seed) {
    $('auth-legacy-detail').textContent =
      'Une ancienne cl\u00e9 illisible a \u00e9t\u00e9 supprim\u00e9e de ce navigateur et ne peut pas \u00eatre r\u00e9cup\u00e9r\u00e9e. Reconnectez-vous avec une cl\u00e9 g\u00e9r\u00e9e hors du navigateur.';
    $('auth-legacy-download').hidden = true;
    $('auth-legacy-discard').hidden = true;
    return;
  }
  $('auth-legacy-account').textContent = legacy.accountHex;
  if (typeof $('auth-legacy').scrollIntoView === 'function') $('auth-legacy').scrollIntoView({ block: 'start' });

  $('auth-legacy-download').addEventListener('click', () => {
    // Re-read at click time so the seed is not held in a closure while the
    // notice sits on screen.
    const current = readLegacyKey();
    if (!current || !current.seed) return;
    const url = URL.createObjectURL(new Blob([current.seed], { type: 'application/octet-stream' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'openinfra-account-' + current.accountHex.slice(0, 8) + '.seed';
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    removeLegacyKey();
    finishLegacyNotice('Cl\u00e9 enregistr\u00e9e dans votre fichier et supprim\u00e9e de ce navigateur. Gardez ce fichier hors du navigateur.');
  });
  $('auth-legacy-discard').addEventListener('click', () => {
    removeLegacyKey();
    finishLegacyNotice('Ancienne cl\u00e9 supprim\u00e9e de ce navigateur sans sauvegarde.');
  });
}

function finishLegacyNotice(message) {
  $('auth-legacy-download').hidden = true;
  $('auth-legacy-discard').hidden = true;
  $('auth-legacy-detail').textContent = message;
}

function init() {
  const legacy = readLegacyKey();
  if (legacy) offerLegacySeed(legacy);

  const existingSession = sessionStorage.getItem(SESSION_KEY_STORAGE);
  const existingExpiry = sessionStorage.getItem(SESSION_EXPIRY_STORAGE);
  const existingAccount = sessionStorage.getItem(SESSION_ACCOUNT_STORAGE);
  if (existingSession && existingExpiry && existingAccount && new Date(existingExpiry) > new Date()) {
    renderLoggedIn(existingAccount, existingExpiry);
  }

  $('auth-request-challenge').addEventListener('click', () => {
    requestChallenge().catch(error => showLoginMessage('La demande de d\u00e9fi a \u00e9chou\u00e9 : ' + error.message));
  });
  $('auth-connect').addEventListener('click', () => {
    submitSignature().catch(error => showLoginMessage('La connexion a \u00e9chou\u00e9 : ' + error.message));
  });
  $('auth-logout').addEventListener('click', logout);
  $('auth-issue-key').addEventListener('click', () => {
    issueAPIKey().catch(error => showAuthMessage('Erreur : ' + error.message));
  });
}

init();
})();
