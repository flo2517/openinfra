# ADR-063: Tenant and provider web console (AWS Management Console and Billing equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). Billing views depend on ADR-059, which is still Proposed, so the billing parts stay gated on it. This acceptance authorizes no code change now: the first console slice removes the stored key as decided below. Refs #347.

It is not one of the gates named in ADR-012 §6 or ADR-043 §5. It answers issue #347, which asks for the
browser-based tenant and provider console of the AWS equivalent (tracking issue #255, section P4).

**Dependencies (open PRs, not on `main` at the time of writing).** This ADR reads three documents that
are not yet accepted and are not on `main`:

- ADR-053 (tenant observability, branch `claude/adr-053-tenant-observability`): the dashboards read logs,
  metrics and alarms from it.
- ADR-059 (economic model and mainnet, branch `claude/adr-059-economic-model-mainnet`): billing and
  invoices depend on its unresolved economic questions.
- ADR-062 (CLI, SDKs and Terraform, branch `claude/adr-062-cli-sdk-terraform`): signing happens locally
  in the CLI or SDK, and the Portal is optional there too.

Where this ADR relies on one of them, it says so and cites the section. If any of the three changes
during review, §Decision and §Open questions must be re-read against it.

**Numbering note.** `063` follows ADR-062 in submission order. ADR-052 to ADR-061 exist only on open
branches, so the number is not checked against any `main` listing.

## Context

### What issue #347 asks

Issue #347 asks for four things:

1. A **tenant console**: catalogue of offers and prices, deployment, stop, logs and metrics, secrets,
   volumes, billing and escrow.
2. **Chain reads through a light client in the browser** (the issue cites ADR-043 §3), **signing by the
   user's wallet**, and no mandatory backend.
3. A **provider console**: revenue, reputation, bond, slashing, and the state of hosted workloads.
4. An acceptance criterion: a new user deploys a container end to end from a content-addressed console
   (ADR-037), with only a wallet.

The issue cites the existing read-only dashboard and ADR-014 and ADR-037 as the starting point.

### What exists today, read from source

All line numbers below were read on `main` at `d194556`.

- **Operator-facing dashboard, served by the Control Plane.** `control-plane/internal/dashboard/dashboard.go:280-319`
  (`Server.Handler`) registers the routes. The static assets are served at `GET /dashboard/`
  (`dashboard.go:311`) from the embedded `assets/` directory. `CLAUDE.md` calls the dashboard "read-only".
  That description is not accurate for the tenant routes, which include writes:
  - `POST /api/v1/auth/login`, `POST /api/v1/auth/api-keys` (`dashboard.go:295-296`);
  - `POST /api/v1/my/workloads` (submit) and `POST /api/v1/my/workloads/{workload_id}/stop`
    (`dashboard.go:304`, `:306`), both behind `requireRole(userauth.RoleTenant, …)`.
  The operator views are read-only (`dashboard.go:307-310`).
- **Tenant workload handlers are Control Plane handlers.** `control-plane/internal/dashboard/tenantviews.go:108`
  (`myWorkloads`), `:167` (`myWorkload`), `:260` (`stopMyWorkload`), `:355` (`submitMyWorkload`). The tenant
  is authenticated by a bearer key, not by a signature over the request: `submitMyWorkload` takes the
  identity that `requireRole` resolved (`tenantviews.go:361-368`).
- **Session model.** Wallet login (`dashboard/auth.go:62-100`, `authLogin`) returns a short-lived
  `session_key` and `expires_at` (`auth.go:93-96`). A long-lived API key can be issued by an authenticated
  caller (`auth.go:114-127`). Both are bearer credentials issued and checked by the Control Plane
  (`auth.go:181-186` parses `Authorization: Bearer`).
- **Browser-held key material today (a pattern this ADR must not copy).** `control-plane/internal/dashboard/assets/auth.js`:
  - `auth.js:23`: `LOCAL_KEY_STORAGE = 'openinfra_wallet_key'`;
  - `auth.js:37-39`: a comment says the private key "persists … in localStorage … this key *is* the user's
    identity";
  - `auth.js:43`: the key is read from `localStorage`; `auth.js:53-55`: a fresh Ed25519 pair is generated with
    WebCrypto and the **private key is written as a JWK to `localStorage`**, unencrypted and extractable;
  - `auth.js:159`: the challenge is signed with that key.
  A script running in the page origin (an XSS, or a malicious dependency) can read this key. This is the
  central risk for the console and is addressed in §Decision 3.
- **Session key in sessionStorage.** `auth.js:24-25` and `:173-174` store the Control-Plane session key and its
  expiry in `sessionStorage`. That is readable by any script in the same origin, though it is cleared when the
  tab closes.
- **Front-end dependencies.** The dashboard has no `package.json` and no build step; its assets are plain
  `.js`, `.css` and `.html` files (`assets/`: `app.js`, `auth.js`, `config.js`, `operator.js`, `tenant.js`,
  `sw.js`). A service worker is present (`assets/sw.js:58`, `:71`).
- **DOM sinks.** `assets/app.js:8-10` (`text`, `status`, `row`) assign `textContent`. A search of `assets/*.js`
  for `innerHTML` finds only a comment (`auth.js:72`). This is good practice and should be a test (§Tests).
- **Current security headers.** `dashboard.go:580-592` (`securityHeaders`) sets
  `Content-Security-Policy: default-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'`
  (`dashboard.go:582`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
  `Cache-Control: no-store` on `/api/` paths. These headers exist only when the Control Plane serves the page.
- **CORS.** `control-plane/internal/dashboard/cors.go:69-93` (`corsAllowlist`) refuses non-allowlisted origins
  with 403 (`cors.go:93`); `cors.go:30` (`isCredentialedPath`) scopes the credentialed paths.
- **Wallet login.** `control-plane/internal/walletlogin/walletlogin.go:37-38` accepts Ed25519 (scheme 0) and
  Sr25519 (scheme 1). The HTTP handler accepts a 64-byte signature (`dashboard/auth.go:84`). ADR-014 is accepted.
- **TLS curves.** `control-plane/internal/pki/tls.go:26-28` (`CurvePreferences`) returns
  `X25519MLKEM768, X25519` and nothing else, per ADR-048 §2. The helper is used at `tls.go:208`. This is the
  allowed set for every TLS listener, including any future Portal listener.
- **Metering evidence.** `control-plane/internal/metering/signing.go:1-5` describes the Control Plane's
  "append-only evidence/invoice trail", built from Agent-signed `MeteringSummary` values. `signing.go:101`
  (`verifySignature`) checks Ed25519 signatures. The Control Plane verifies usage; it does not issue
  a tenant-facing invoice on-chain.
- **Escrow and billing on chain.** ADR-029 and ADR-030 (accepted) define escrow settlement and the protocol
  fee. ADR-059 (open PR) lists the unresolved economic questions (§Open questions 5–7).
- **Provider-agent metrics are stubs.** Tenant metrics are not available to any console today: see ADR-053
  §Context, which cites `provider-agent/crates/agent-api/src/lib.rs:168-175`.
- **Secrets.** No secret field exists in any workload contract. ADR-051 (**Proposed**, on `main`, Refs #344)
  describes the key hierarchy. ADR-045 §3 (accepted) defines delivery through an encrypted envelope to the
  provider's key.
- **Content-addressed distribution.** ADR-037 (accepted) defines the release path, the `api_origin` pinned
  inside the CID, the canonical DNSLink root, and the rollback mechanism (ADR-037 §§2–4, §9).

### The kill test for this ADR

ADR-043 §2 defines the Control-Plane-kill test. A console is a Portal (ADR-043 §1). It is judged against
the rows it serves:

- **K2** (workload submission) and **K5** (stop): the console may offer both, but only as a view over a
  transaction the tenant signs.
- **K7** (settlement): the console may show escrow state.
- **K9** (observation): the console is the main reader for humans. It may not be the only reader.

## Decision

### 1. The console is an optional Portal, with no authority

The console is a **Portal** in the sense of ADR-043 §1. It is a static, content-addressed web application
(ADR-037), plus optional indexing and relay services that anyone may run. Its rules are the ones ADR-043 §1
sets for every Portal:

1. **The network works without any console.** Every action a console offers (deploy, stop, read logs, read
   escrow, rotate a secret) must have a documented path through the CLI and SDK (ADR-062) or through a
   wallet that signs a decoded call. A console page is never the only way to do anything.
2. **No authority.** The console holds no origin, no key and no credential that can change a consensus fact,
   move funds, or misdirect a workload. Control Plane endpoints that the console calls keep their current
   behaviour, and no new Control Plane authority is added, even transitionally (AGENTS.md "Staged
   Architecture"). In particular, no endpoint may be added that signs an extrinsic on behalf of a tenant or
   provider.
3. **Relay is allowed; signing is not.** A console may relay an extrinsic that the user has already signed,
   and may index and display chain and event-log data. It may never produce a signature that the user did not
   make on the page, nor hold a key that can produce one.
4. **Not on any packet path.** A tenant's workload traffic never passes through the console (ADR-042's owner
   ruling, generalized by ADR-043 §1).

**Today's dashboard does not meet rule 2 as written.** The tenant submit and stop endpoints
(`dashboard.go:304`, `:306`) are Control Plane writes that run with the Control Plane's authority over
PostgreSQL and the orchestrator. Under ADR-043 §3 ("Workload submission: Tenant, on-chain + off-chain") that
is a convenience path that must be replaceable by a signed scheduling request. This ADR does not remove
them. It requires that the console's use of them be documented as a convenience, and that no new write
endpoint be added to serve the console.

### 2. Where a signature comes from

Every signature a user makes through the console is produced **locally, by a key the user controls**, and
never by the Portal. Three signing paths are permitted, in order of preference:

| Path | Where the key lives | Who signs | Status |
|---|---|---|---|
| **A. Wallet extension** (Substrate-compatible wallet) | In the wallet, outside the page | The wallet, after showing the decoded call | **Preferred.** The console sends a call to the wallet, and the wallet shows what it will sign. |
| **B. Local CLI or SDK** (ADR-062) | On the tenant's machine, keystore per ADR-062 §3 | The local tool | **Required path for every console action** (rule 1 of §1). The console displays the command. |
| **C. In-page key** (WebCrypto) | A non-extractable `CryptoKey` in IndexedDB | The page | **Opt-in only, convenience.** Never for provider keys. Never in `localStorage`. |

Rules that apply to all three paths:

- **No plaintext tenant key or secret in the browser.** The console never holds a tenant's seed, a
  derived private key, or a plaintext secret value. The existing `localStorage` key (`auth.js:37-55`) is
  the exact pattern forbidden here. Path C uses `extractable: false`, so the key cannot be read back as bytes,
  but the page can still ask it to sign while it is open, so every signature in path C needs a per-action
  confirmation that shows the decoded call.
- **Show what is signed.** The signing step shows the decoded call (module, function, arguments), the spec
  hash, the lease or escrow amount, and the signing account. This is the mitigation ADR-043's threat model
  requires ("Malicious Portal shows the tenant a different request than it asks it to sign").
- **Secrets never pass through signing.** A workload secret is encrypted to the chosen provider's key with
  the ADR-045 §3 envelope (hybrid X-Wing KEM, which is what the code uses,
  `provider-agent/crates/agent-chain/src/hybridkem.rs`) before it leaves the browser. The console never
  stores the plaintext after it is sent. Until ADR-051 is accepted, the console offers no secret entry.

### 3. Storage in the browser

- The console stores **no tenant or provider secret** in `localStorage`, `sessionStorage` or cookies.
- A session credential (the `session_key` returned by `auth.go:93-96`) may be held in memory. If it must
  survive a reload, it is held in `sessionStorage` with a short expiry, as today (`auth.js:173-174`). This is
  a weaker form of the XSS exposure already discussed, and is accepted only for a session credential, never
  for a signing key.
- The migration of the existing dashboard away from `openinfra_wallet_key` (`auth.js:23`) is an owner
  decision (§Open questions 2). This ADR recommends it be done in the first slice of the console.

### 4. Chain reads

- Reads of finalized chain state go through a light client running in the browser (ADR-043 §3). The
  console may also read through the Portal's indexer. Each indexed value shown to a user must say which of
  the two sources produced it, and must show a degraded state when the indexer is stale, never a silent empty
  result (ADR-012 §4, "Data availability").
- The choice of browser light client is an open question (§Open questions 6). It must be a finality-verifying
  client, never a trusted RPC endpoint (ADR-044 §2; ADR-062 §4).
- Reads of finalized state are the basis for reporting `RUNNING`, a settled payment, or a reputation value.
  A console screen never shows those before finality (AGENTS.md "Integration and Contract Rules").

### 5. Pages

Scope of the tenant console, with the dependency each page needs:

| Page | Reads | Writes (all signed locally, §2) | Depends on |
|---|---|---|---|
| Offer catalogue and prices | Finalized `pallet-resource-market` offers | None | ADR-059 §6 (price model) |
| Deploy a workload | Offers, the tenant's account | Signed scheduling request with spec commitment (ADR-045 §2) | ADR-045 (accepted), ADR-046 (accepted) |
| Stop a workload | Lease state | Signed stop by the tenant (ADR-045 §5) | ADR-045 §5 |
| Logs and metrics | Tenant sink (ADR-053 §§2, 4–5, 7) | None | ADR-053 (open PR) |
| Secrets and volumes | Encrypted envelopes | Encrypted secret delivery | ADR-051 (Proposed), ADR-034 (volumes, accepted) |
| Billing and escrow | `pallet-escrow` state, signed metering evidence (ADR-029 §6) | Top-up, if any | ADR-059 §§1, 5, 7 (open PR) |
| Provider revenue, reputation, bond, slashing, hosted workloads | Finalized provider and reputation state | Provider-signed acknowledgements, via the Agent (ADR-044) or provider CLI, never the console | ADR-036 (accepted), ADR-041 (Proposed), ADR-044 (accepted) |

The provider console does not hold provider keys. Provider acknowledgements (`RUNNING`, stop, failure)
are sent by the Agent under ADR-044. The console is a view.

### 6. Billing and invoices

Billing and invoices are economic choices. Each one below is an open question for the accepting reviewer,
with a recommendation, and each depends on ADR-059 (open PR).

- **Billing is a view, not a ledger.** The console computes a bill from escrow events and signed metering
  evidence (ADR-029). It stores no bill of its own. A Portal-generated invoice is a document, not a fact, and
  must say so.
- **No fiat in the Portal.** Display prices in `OINF` only (ADR-059 §1, Open question 1). Any fiat display is
  a client-side conversion that the user configures, from a source the user chooses. The Portal does not
  supply the rate.
- **No on-chain invoice PDF.** Only hashes and commitments go on-chain (ADR-012 §3). An invoice
  can be anchored by the hash of its contents, never by its body.

### 7. Web-application security (mandatory)

These controls are required for any console build. They are not optional hardening.

| Threat | Mandatory mitigation |
|---|---|
| **XSS** | Strict CSP (`script-src 'self'`, no `unsafe-inline`, no `unsafe-eval`), delivered by a response header on the canonical tier (`dashboard.go:582` already does this). On a gateway the console does not control, the CSP moves into a `<meta>` tag inside the signed tree (ADR-037 §5). All DOM writes use `textContent` or a sanitizer that is tested. The console's test suite must fail on `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` and `eval`-class APIs. `require-trusted-types-for 'script'` is recommended, and is an open question if the browser support gap matters. |
| **CSRF** | The console uses bearer credentials in the `Authorization` header, not cookies. No cookie may carry a credential without a new ADR. If one is ever added, it is `SameSite=Strict`, with a CSRF token checked on every state-changing request. |
| **Clickjacking** | `frame-ancestors 'none'` as a response header on the canonical tier (`dashboard.go:582`). `frame-ancestors` is ignored in a `<meta>` CSP (ADR-037 §5), so on a third-party mirror it cannot be enforced. The signing step must not depend on UI that a frame could cover: a wallet signature is confirmed in the wallet, and path C confirmation is a user gesture on a page that cannot be framed. |
| **Phishing / origin clones** | Origin pinning and CORS allowlist for every credentialed request (ADR-037 §4). This is the load-bearing control, not CSP. A live real-time relay cannot be stopped by signatures (ADR-037 §4, residual risk), and this ADR does not claim it can. |
| **Supply chain (front-end dependencies)** | No third-party script, font, or CDN at runtime. Dependencies are pinned by lockfile and vendored into the content-addressed tree, so a CID fixes the exact bytes (ADR-037 §2). Each build records a dependency inventory in the signed release manifest. A new dependency requires review. Lockfile changes fail CI unless reviewed. |
| **Content-addressed distribution (ADR-037)** | The signed manifest is published outside the bundle (ADR-037 §2). The console checks the manifest signature against the release key before it runs. Mirror gateways are untrusted and may serve only copies of a CID that matches. A gateway that serves an unsigned or mismatched tree must produce an explicit error (ADR-012 §4). |
| **Malicious Portal** | The console shows the decoded call before any signature (§2). The console never signs. A user can bypass the console entirely with the CLI (ADR-062). |
| **Session theft** | Session credentials are short-lived (`auth.go:93-96`, `expires_at`), revocable, and never used to sign. |

### 8. Transport security

- **Key exchange.** Every TLS listener the console or its Portal uses sets `CurvePreferences` to
  `X25519MLKEM768, X25519`, as `control-plane/internal/pki/tls.go:26-28` already does (ADR-048 §2). A
  browser-facing edge (reverse proxy, CDN, gateway) must be configured to exclude `secp256r1`, `secp384r1`
  and `secp521r1`. The browser's own offer of P-256 is not a problem, but the server must not select it.
- **Certificates.** Browser-facing HTTPS certificates are **RSA, at least 3072 bits**, as ADR-048 §1 allows
  ("RSA only for browser-facing HTTPS certificates"). No ECDSA or Ed25519 leaf, because browsers do not accept
  Ed25519 certificates (ADR-048 §1).
- **Internal (Portal to Control Plane, Portal to chain node).** Ed25519 leaves, mTLS as ADR-027 requires, with
  the same key-agreement list.
- **Long-lived identities.** A tenant or provider's long-lived account key is hybrid, Ed25519 plus ML-DSA
  (ADR-050 §1; ML-DSA-65 for tenant and provider keys). The console can only sign with that key if the
  signing path (§2) supports the composite. Browser WebCrypto support for ML-DSA was **not verified** for this
  ADR (§Verification), so path C is not usable for a long-lived tenant key until it is. Path A (wallet) and
  path B (local tool) must support the composite before any long-lived key is used through the console.

### 9. Staged rollout and rollback (ADR-012 §7)

Each stage keeps the one before it working. No stage removes the CLI path.

1. **Stage C0: read-only, from the light client and the indexer.** Catalogue, provider views, public
   escrow state. No signing. Rollback: unpublish the new CID (ADR-037 §9); the Control Plane dashboard
   (`dashboard.go:311`) is unchanged.
2. **Stage C1: tenant deploy and stop, path A and B.** A wallet signs the scheduling request and the stop.
   The Control Plane write path (`dashboard.go:304`, `:306`) stays available as a convenience. Rollback: remove
   the signing page from the release; the CLI (ADR-062) carries on.
3. **Stage C2: logs, metrics and secrets**, after ADR-053 and ADR-051 are accepted. Rollback: hide the pages,
   keep the sink and envelope formats, which the CLI reads too.
4. **Stage C3: billing views and invoices**, after the ADR-059 gates named in its §9 are met. Rollback: hide the
   pages; billing data stays in escrow and the evidence trail.
5. **Stage C4: provider console**, after ADR-041 and ADR-044 are in place for the provider's own signed
   acknowledgements.

A stage that cannot be rolled back has not met its exit criteria (ADR-012 §7).

### 10. Data placement and new storage

This ADR introduces **no database and no storage layer**. The console keeps its state in the browser (§3)
and on the content-addressed tree it is served from (ADR-037). Any server-side state a Portal later needs for
the console (saved views, notification subscriptions, an index beyond the one the Control Plane already keeps)
requires its own ADR under ADR-012 §6 and AGENTS.md's prohibition on new databases.

## Threat model

New exposure this console creates, beyond ADR-012 §2 and ADR-043's threat model:

| Threat | Effect | Mitigation |
|---|---|---|
| Plaintext key in browser storage (today's `auth.js:55`) | Any XSS reads a tenant's identity key and signs as the tenant | §2 and §3: no key in `localStorage`; path C non-extractable, with per-action confirmation |
| Page shows a different call than the one signed | Tenant signs an unintended workload or transfer | Decoded call shown in the wallet or the confirmation step; the console never signs (§2, §7) |
| XSS through a rendered value (logs, provider names, workload names are attacker-chosen) | Script runs in the console origin | `textContent` only, strict CSP, Trusted Types as recommended, tests (§7) |
| Malicious dependency in the front-end bundle | Script runs with the console's authority | No runtime CDN, lockfile, vendored tree, dependency inventory in signed manifest (§7) |
| Cloned console on a mirror gateway | Credential harvesting | CORS allowlist and pinned `api_origin` (ADR-037 §4); signing needs the wallet or local tool, so a clone cannot sign |
| Clickjacked signing confirmation | User approves a call they did not read | No framing on canonical tier; wallet-side confirmation; path C confirmation not framable |
| Indexer lies about chain state | Tenant believes a workload is `RUNNING` or a payment settled | Finality rule (§4); light client; the console labels the source of every value |
| Console becomes the only path for some action | Network depends on the Portal (kill-test violation) | §1 rule 1; CLI parity test (§Tests) |
| Console adds a write endpoint with authority | Control Plane regains authority | §1 rule 2; review gate: no new Control Plane write route for the console |
| Billing shown from a stale or partial evidence set | Tenant pays or disputes the wrong amount | Bill marked partial when evidence is missing (ADR-029 quarantine); amounts from escrow events, not the Portal |
| Session credential stolen from `sessionStorage` | Attacker acts for the session until expiry | Short expiry; credentials never sign; revocation |

## Tests required

A future implementation must pass each of these. Each is a separate test, and each reports its result on its
own.

1. **No plaintext key in browser storage.** A browser test loads the console, completes a sign-in and a deploy,
   and asserts that `localStorage` and `sessionStorage` contain no key material (no JWK, no seed, no value
   matching a private-key shape). Fails on the current `auth.js:55` pattern.
2. **Non-extractable keys.** Any `CryptoKey` the console creates has `extractable: false`; the test calls
   `crypto.subtle.exportKey` and expects a rejection.
3. **Signing parity with the CLI.** For each console action in §5 that is signed, the CLI or SDK (ADR-062)
   produces the same extrinsic bytes and spec commitment from the same inputs. A mismatch is a failure.
4. **Kill-test parity.** Every console action has a documented CLI or SDK path. A test fails if a console
   action has no CLI equivalent, and it runs with no Portal process running (K2, K5, K9 rows).
5. **No Control Plane authority added.** A test enumerates the routes registered in `dashboard.go:280-319` and
   fails if a route is added that signs a transaction, holds an origin, or writes a consensus-relevant value
   for the console. The existing routes are whitelisted by name.
6. **Decoded call shown before signing.** For each signed action, a test checks that the confirmation step
   displays the module, function, arguments, spec hash, amount and account before the signing request is sent.
7. **Secrets never persisted in plaintext.** After a secret is sent, a test asserts that the plaintext value is
   absent from the DOM, from storage, and from network logs captured by the test. The request body must be the
   ADR-045 §3 envelope.
8. **Security headers.** The canonical response carries the CSP of `dashboard.go:582`, `frame-ancestors 'none'`,
   `nosniff`, and `no-referrer`. A test also checks that the CSP in the `<meta>` tag of a mirror build matches the
   canonical CSP except for `frame-ancestors`, which the test records as not enforced on mirrors.
9. **No unsafe DOM sinks.** A static check fails on `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
   `eval`, `new Function`, and `setTimeout` with a string argument, in every `.js` file of the release.
10. **Dependency pinning.** A CI check fails if the lockfile changes without a review label, if any runtime
    script URL points outside the release tree, or if a dependency is missing from the release's inventory.
11. **Content-addressed integrity.** A test loads the console from a mirror that serves a modified tree and
    expects an explicit error, never a partially running console (ADR-037 §3, ADR-012 §4).
12. **Origin pinning.** A test loads the console from an origin not on `allowed_login_origins` and expects every
    credentialed request to fail with a CORS refusal (`cors.go:93`), with no credential sent.
13. **TLS curves.** A handshake test against every console-facing listener asserts that the server selects
    `X25519MLKEM768` or `X25519` and never `secp256r1`, `secp384r1` or `secp521r1`, even when the client offers
    them first. A certificate test asserts RSA ≥ 3072 for browser-facing leaves.
14. **Degraded-mode reporting.** With the indexer stopped, the console shows a stale label and the light-client
    source; it never shows an empty list as a success.
15. **Stage rollback.** For each stage in §9, a test removes the stage's pages from a release and checks that the
    CLI path still completes the stage's actions end to end.
16. **Billing reproducibility.** The bill shown for a lease equals the bill recomputed from escrow events and signed
    metering evidence, and the test marks a bill partial when a metering summary is missing.

## Out of scope

- **Any new database or storage layer.** The console introduces none. Any server-side state requires its own ADR
  under ADR-012 §6 and AGENTS.md's prohibition on new databases.
- **The mechanism of the browser light client**, the wallet protocol, and the ML-DSA browser implementation. Each
  is a separate decision (§Open questions 6–7).
- **Tenant observability itself** (logs, metrics, alarms): ADR-053. The console only displays them.
- **Key hierarchy and secret rotation**: ADR-051. The console only uses it.
- **Economic parameters**: ADR-059. The console displays them.
- **The CLI, SDK and Terraform provider**: ADR-062.
- **Hosting infrastructure**: the operator chooses how to run a canonical gateway and mirror (ADR-037 §8).
- **A fiat payment rail, card payments, or any custodial top-up.** Custody is excluded by ADR-043 §8 and by §6.
- **Renaming** the existing `control-plane/internal/dashboard` package or its routes. The existing operator dashboard
  keeps working unchanged.
- **Fixing the existing `auth.js` key storage.** This ADR records it as a finding and recommends a migration; it does
  not change the code.

## Consequences

- The console becomes a measurable Portal, judged by the rows of the kill test it serves (§Context). It cannot be
  the reason a row passes or fails.
- The tenant's identity key stays with the tenant. Sign-in and deploy are possible with a wallet alone, as the
  acceptance criterion of #347 asks, once Stage C1 is in place.
- The existing operator dashboard keeps its read paths. Its tenant write routes are documented as convenience paths
  (§1), which is a change in how they are described, not in how they behave.
- **The existing dashboard's browser key storage is a finding that needs action regardless of this ADR's acceptance.**
  It is recorded here so that the console's first slice removes the `localStorage` pattern (`auth.js:55`).
- Billing waits for ADR-059. Until it is accepted, only the escrow view and the signed-metering view (ADR-029) can
  ship.
- The console depends on three open PRs (ADR-053, ADR-059, ADR-062) and on two Proposed documents (ADR-041, ADR-051).
  Stage C0 needs none of them.
- Every console release carries a dependency inventory in its signed manifest. That raises the cost of a dependency
  change, on purpose.

## Decisions (accepted 2026-12-18)

- Q2 (localStorage key): retire the stored Ed25519 key in the first console slice, and migrate existing users to signing path A or B. Whether existing keys are rotated on migration stays open (ask the owner in that slice). Reason: an extractable key in localStorage is the central risk.
- Q6 (smoldot in the browser): not decided here. Any smoldot modification is deferred to the owner's separate licence decision (ADR-050 Q3). Reason: this ADR must not decide it.
- Q7 (long-lived keys in the browser): no long-lived tenant or provider key through path C until WebCrypto or an audited library provides ML-DSA-65 for the composite signature. Paths A and B support the composite first. Reason: no browser key path can carry ML-DSA today.
- Q9 (provider slashing and bond view): not before ADR-041 is accepted. Reason: the view depends on a rule that is not yet decided.
- Q10 (secret entry): not before ADR-051 is accepted. Reason: secret entry depends on that key hierarchy.
- Q11 (stale ADR-045 §3): the console follows the code (X-Wing). ADR-045 §3 is amended in its own document, not here. Reason: the code is the fact.
- Q12 (CLAUDE.md wording): the dashboard wording is corrected in a separate change, which is done in another PR. Reason: a documentation fix that does not belong in this ADR.
- Provider plaintext visibility: not applicable to this ADR beyond the threat model already stated. Reason: none recorded; the threat model already stated covers it.

## Open questions for the accepting reviewer

Each question has a recommendation. The owner decides.

1. **Which signing path is primary?** (§2.) *Recommendation:* path A (wallet extension) as primary, path B (local
   tool) as the always-available fallback, and path C only as an explicit opt-in for non-provider, non-long-lived
   keys until ML-DSA is available in the browser.
3. **Which hosting tier may sign?** (§7.) *Recommendation:* the canonical DNSLink tier only, for any page that
   offers a signed action. Mirror tiers may serve read-only pages, and the page says which tier it came from.
4. **Where do bills and invoices come from?** (§6.) *Recommendation:* bills are computed views from escrow events and
   signed metering evidence (ADR-029); no Portal-issued invoice is a fact; invoice hashes may be anchored on-chain,
   bodies never.
5. **Launch price and fee for billing views** depend on ADR-059 Open questions 1, 5 and 6. *Recommendation:* display
   `OINF` only (ADR-059 §1); launch with a zero protocol fee under governance (ADR-059 §5, Option B); providers post
   bounded integer prices per unit (ADR-059 §6). The console displays these, and does not set them.
8. **Is `require-trusted-types-for 'script'` mandatory**, or a recommendation? (§7.) *Recommendation:* mandatory on the
   canonical tier, since browser support is the only blocker, and the console has no third-party script to break.

## Verification

- **Read in full:** `AGENTS.md`; `docs/adr/043-control-plane-optional-end-state.md`;
  `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`; `docs/adr/048-no-nist-p256.md` (status, §§1–2);
  `docs/adr/050-post-quantum-hybrid-signatures.md` (status, context); `docs/adr/045-tenant-identity-and-spec-delivery.md`
  (status, context, §1); `docs/adr/051-tenant-secrets-and-key-management.md` (status, context); `docs/adr/037-content-addressed-frontend-distribution.md`
  (§§4–5 read in part, section headings checked); `docs/adr/014-wallet-based-dashboard-login.md` (status).
- **Read in part, from the dependency branches:** ADR-062 (`origin/claude/adr-062-cli-sdk-terraform`, §3 and section
  headings); ADR-053 (`origin/claude/adr-053-tenant-observability`, section headings and Context); ADR-059
  (`origin/claude/adr-059-economic-model-mainnet`, Open questions 1–15 and section headings). These are open PRs;
  they may change.
- **Checked against source, on `main` at `d194556`:** `control-plane/internal/dashboard/dashboard.go` (routes `:280-319`,
  static `:311`, `securityHeaders` `:580-592`, CSP `:582`); `tenantviews.go` (`:108`, `:167`, `:260`, `:355`, identity
  `:361-368`); `auth.go` (`:62-100`, `:114-127`, `:181-186`); `cors.go` (`:30`, `:69-93`); `assets/auth.js` (`:23-25`,
  `:37-55`, `:159`, `:173-174`); `assets/app.js` (`:8-10`); `assets/sw.js` (`:58`, `:71`); `walletlogin/walletlogin.go`
  (`:37-38`, `:144`); `pki/tls.go` (`:26-28`, `:208`); `metering/signing.go` (`:1-5`, `:101`). Searches run:
  `innerHTML` across `assets/*.js` (only a comment at `auth.js:72`), `localStorage`/`sessionStorage` (as above),
  `package.json` under the dashboard (none).
- **Not verified:** browser WebCrypto support for Ed25519 signing and ML-DSA (no browser test was run; the ADR states
  this as an open point); the current state of CSP `require-trusted-types-for` support across browsers; whether the
  existing dashboard's `auth.js` key is used by any other script. The ADR-037 line numbers it cites (`dashboard.go:503-513`)
  do not match `main` at `d194556`; this ADR cites the lines it checked.
- **Not run:** no build, no test, no browser. This change is documentation only, and `git diff --stat` shows one new file.
