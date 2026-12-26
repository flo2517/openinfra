# ADR-048: NIST P-256 (and P-384, P-521) are prohibited

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08). The prohibition is the
owner's own decision: *« faut dire qu'on doit bloquer p-256 et pas s'en servir »*. The owner then
accepted this ADR's scope and enforcement (*« OK for ADR-048 »*) in answer to "accept ADR-048,
extending the ban to P-384/P-521?".

The Open questions are settled as follows:
1. The ban extends to **P-384 and P-521** (§1).
2. The hybrid `X25519MLKEM768` stays in the TLS allow-list (§2).
3. RSA is allowed for browser-facing certificates only (§1).

Nothing here is implemented by this document; issue #242 carries the implementation.

**Numbering note.** `048` follows ADR-047 (PR #239) in submission order.

## Context

### What the code uses today

OpenInfra already standardizes on the Curve25519 family, and nothing on `main` generates a P-256 key:

- **Signatures**:
  - Ed25519 for Agent identity, mTLS leaf certificates (`control-plane/internal/pki/ca.go:50-52,130-132`,
    which return `ErrNotEd25519Key` otherwise, per ADR-027), the event log, frontend releases and
    metering;
  - sr25519 and Ed25519 on the chain (`blockchain/node/src/chain_spec.rs`).
- **Key agreement**: X25519 for event-log encryption
  (`control-plane/internal/eventlog/encryption.go:67`) and for ADR-045's HPKE spec envelope.
- **Dev certificates** (`deployments/scripts/generate-dev-certs.sh`): the CA, bridge and validator keys
  are Ed25519 (`:37,80`). The Agent's dev server certificate is RSA-3072 (`:102`).

### Where P-256 can still get in: library defaults

1. **TLS key exchange.**
   - Go: no `tls.Config` in the Control Plane, `eventwitness`, `workloadctl`, `agentmanager` or
     `networkvalidator` sets `CurvePreferences`, so Go's default list applies, and it includes P-256.
   - Rust: the Agent uses rustls 0.23 with its default crypto provider, whose key-exchange groups
     include `secp256r1`.

   Both stacks prefer X25519, so peers negotiate X25519 today. P-256 is still accepted whenever a peer
   offers only P-256.
2. **TLS signature schemes.** The Agent's verifier delegates `supported_verify_schemes` to webpki
   (`provider-agent/crates/agent-cli/src/mtls.rs:204-205`), which accepts `ECDSA_NISTP256_SHA256`.
3. **Chain node transports.** The node builds both network backends
   (`blockchain/node/src/command.rs:111-117`). The lockfile carries `libp2p-quic`, `libp2p-tls` and
   `litep2p`. libp2p's QUIC/TLS transport and WebRTC transports authenticate with **ECDSA P-256
   certificates**. Only TCP and WebSocket with Noise (X25519 + Ed25519) avoid P-256.
4. **Future identities.** WebAuthn passkeys (ES256) and most hardware enclaves and TPMs offer only
   P-256. Each is an obvious route for tenant or operator keys (ADR-045, ADR-041).

## Decision

### 1. The prohibition

**NIST P-256 is prohibited** in every key, signature, key agreement, KEM and certificate that an
OpenInfra component generates, accepts or verifies. The curve is also known as secp256r1 or
prime256v1, and it appears as ECDSA-P256, ECDH-P256, ES256 and HPKE `DHKEM(P-256)`. **P-384**
(secp384r1, ES384) and **P-521** (secp521r1, ES512) are prohibited on the same terms (Open question
1, settled at acceptance). The components
are the Provider Agent, the Control Plane / Portal, the chain node and runtime, the validator daemon,
`workloadctl`, `eventwitness`, deployment scripts, and any future client.

The **allowed primitives** are:

| Use | Allowed |
|---|---|
| Signatures | Ed25519; sr25519 (chain accounts); the runtime's existing `MultiSignature` variants |
| Key agreement / KEM | X25519; hybrid `X25519MLKEM768` in TLS |
| Browser-facing HTTPS certificates only | RSA (≥ 3072 bits), because browsers do not accept Ed25519 certificates |

`MultiSignature::Ecdsa` is **secp256k1**, not P-256, so it is unaffected. Removing it would be a
separate decision.

### 2. TLS

- **Go.**
  - One helper in `internal/pki` supplies `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768,
    tls.X25519}`, and every `tls.Config` uses it.
  - Clients check that the server's leaf key is Ed25519 in `VerifyConnection`. Servers already do this
    for client certificates under ADR-027.
- **Rust.**
  - The Agent builds an explicit rustls `CryptoProvider` with key-exchange groups limited to
    `X25519MLKEM768` (where the provider offers it) and `X25519`.
  - `supported_verify_schemes` returns `ED25519` only.
- **The Agent's dev server certificate** moves from RSA-3072 to Ed25519, so mTLS uses no signature
  scheme other than Ed25519.
- **Browser-facing HTTPS** (the dashboard and any future Portal) uses RSA certificates with X25519 key
  exchange. ACME clients often default to ECDSA P-256 keys, so the key type must be set to RSA
  explicitly.

### 3. Chain node networking

- The node listens, advertises and dials only on **TCP and WebSocket with Noise**.
- It refuses `/quic-v1` and `/webrtc-direct` multiaddrs in listen, public and boot-node addresses.
  Where a feature flag can remove a QUIC or WebRTC transport from the build, the implementation does
  so.
- Before relying on that, the implementation verifies which transports each backend actually enables
  at runtime.
- **Consequence:** a light client running in a browser cannot reach the network over WebRTC. ADR-044's
  embedded light client is unaffected: it runs in the Agent and uses TCP or WebSocket with Noise. A
  browser that needs trustless reads uses secure WebSocket, where §2's browser rule applies.

### 4. Identities

- Tenant, provider, validator and operator keys are never P-256. This rules out WebAuthn/passkey ES256
  credentials as lease signers or account keys (ADR-045), and hardware keys that offer only P-256.
- A device that holds only P-256 may still unlock a local Ed25519 or sr25519 key, but it never becomes
  the identity itself.

### 5. Enforcement

- **CI check.** A denylist script in CI fails on these identifiers in source and configuration
  (documentation and lockfiles excluded):
  - Go: `elliptic.P256`/`P384`/`P521`, `ecdh.P256`/`P384`/`P521`, `tls.CurveP256`/`CurveP384`/
    `CurveP521`, `ecdsa.GenerateKey` called with any NIST curve;
  - generic: `secp256r1`, `prime256v1`, `secp384r1`, `secp521r1`;
  - Rust: `PKCS_ECDSA_P256`/`P384`, `ECDSA_NISTP256`/`384`/`521`, a direct dependency on the `p256`,
    `p384` or `p521` crates;
  - `ES256`, `ES384`, `ES512`.
- **Transitive copies.** P-256 code inside a library is tolerated only when no configured code path
  reaches it. §2 and §3 remove those paths, and the tests below prove it.
- **AGENTS.md.** The Security section gains one sentence pointing to this ADR.
- **Exceptions.** Only a new accepted ADR can make one. An implementation PR never can.

### 6. Rollout and rollback

All of the TLS and node changes are configuration. Both stacks already negotiate X25519, so existing
peers keep working.

1. Go and Rust TLS restrictions, with their tests.
2. Dev Agent server certificate moved to Ed25519. Run `make dev-clean` and regenerate the
   certificates.
3. Node transport restriction.
4. CI denylist.

Rollback means reverting the configuration change. No on-chain state is involved.

## Tests required

1. A Go client offering only P-256 key exchange fails against the Control Plane, and so does a Go
   server tested with such a client. The same holds for the Agent's rustls server and client.
2. A peer presenting an ECDSA P-256 certificate is rejected on both sides, including a P-256
   certificate signed by the right CA.
3. A normal mTLS handshake negotiates X25519 or `X25519MLKEM768` and uses Ed25519 signatures.
4. The node refuses a `/quic-v1` or `/webrtc-direct` listen address and does not dial one.
5. The CI denylist fails on a fixture containing each listed identifier and passes on the current tree.

## Out of scope

- secp256k1 in `MultiSignature`.
- Hash functions and symmetric ciphers.

## Consequences

- One curve family across the system: Ed25519, X25519 and sr25519, plus RSA for certificates that
  browsers verify.
- TLS no longer falls back to P-256, which narrows the protocol surface.
- No WebRTC light clients in browsers, and no passkeys or P-256-only hardware keys as identities.
- New dependencies need checking for P-256 defaults (ACME clients, TLS libraries, libp2p transports).

## Open questions (settled at acceptance; see Status)

1. Extend the prohibition to **P-384 and P-521**? Recommended: yes, for the same reasons. No code uses
   them.
2. Keep the hybrid **`X25519MLKEM768`** (post-quantum) in the TLS allow-list next to X25519?
   Recommended: yes.
3. **RSA for browser-facing certificates only** (§1): acceptable, given that browsers do not accept
   Ed25519 certificates?

## Verification

Checked on `main`:
- `git grep` for `P256`, `secp256r1`, `prime256v1` and `ecdsa`: no code hits. The only hit is
  `architecture_review.md:99`, a comparison table that names ECDSA in passing.
- `control-plane/internal/pki/{ca.go,tls.go}`.
- All `tls.Config` literals under `control-plane/` (none sets `CurvePreferences`).
- `provider-agent/crates/agent-cli/src/mtls.rs`.
- `deployments/scripts/generate-dev-certs.sh`.
- `blockchain/node/src/command.rs`.
- `blockchain/Cargo.lock` (`libp2p-quic`, `libp2p-tls`, `litep2p`).
- `control-plane/go.mod` (Go 1.25, where `tls.X25519MLKEM768` is available).

## Amendment 1: public image hosts (Accepted, 2026-12-25)

Status: Accepted by the repository owner on 2026-12-25, after the security review. In force from that date.

**What the owner decides.** §1 allows RSA for browser-facing certificates only, with 3072 bits or more. This amendment adds one more use of RSA, from 2048 bits, for one client. P-256, P-384 and P-521 stay prohibited everywhere, this client included.

**Scope.** One client only: the TLS client that fetches a VM image from the URL a customer names (`provider-agent/crates/agent-executor/src/vm/image.rs`). The Agent's other connections (mTLS, the Control Plane, the chain, the operator node, storage, mailboxes) keep §1 and §2 as written, including the ED25519-only signature rule.

**What this client may verify, besides Ed25519:**
- in the handshake: RSA-PSS with SHA-256 (`rsa_pss_rsae_sha256`), with an RSA key of 2048 bits or more;
- in the certificate chain: RSA PKCS#1 v1.5 with SHA-256, with keys of 2048 bits or more.

Nothing else changes: TLS 1.3 only, the key exchange groups and cipher suites of §2, the host's name checked against the certificate, the built-in public roots (and the operator's own file, if one is named). No SHA-1 and no ECDSA. The Agent generates and holds no RSA key.

**Why.** Four public image hosts were read on 25 Dec 2026 from a CI runner. Each serves TLS 1.3 to a normal client and fails the handshake when the offer is ED25519 only. No public certificate authority issues Ed25519 certificates to web sites, so this is not a matter of choosing other hosts. On the Ubuntu, Debian and GitHub hosts every key and signature of the chain is RSA with SHA-256; the site's own key has 2048 bits, so a floor of 3072 would reach none of them.

**What it does not reach.** The client follows no redirect, and that rule stays. An address that only redirects still fails: GitHub release links do (seen on 25 Dec 2026: 302 to a signed, short-lived address), and Fedora's download address sends clients to mirrors. The Fedora host's certificate is also signed with a P-384 key, which stays refused. Customers use the direct address of a file. Before the code counts as done, one whole download from Ubuntu's host must pass with the real client, and Debian's public address, which only redirects to a mirror, must be refused with the direct-address message. A whole download from Debian waits until a direct address of its image is found, because the client follows no redirect.

**Why this is bounded.** TLS never vouches for the image. The lease commits to the image's SHA-256 digest, and the Agent checks the downloaded file against it before it uses the file. A wrong certificate can stop a fetch; it cannot change which image runs. Container images already work this way: the Docker daemon fetches them over ordinary web certificates, and their digest decides.

**What the exception exposes.** Someone on the network path who also holds a wrongly issued certificate for the host, or who can break its RSA key, could:
- read the whole URL, with any token in its query. Without that, the network path sees only the host's name, the size and the time. A customer therefore never puts a lasting secret in an image URL; the provider sees it in any case;
- answer with other bytes. They fail the digest check, after at most the limits a customer can already use up with their own URL (size, time and disk space of one download);
- learn nothing about the Agent's keys, the lease or other customers. The site itself sees the provider's address, as with any download.

The Agent also reads RSA certificates that a customer's chosen host sends, with the same library as before.

**Conditions on the code.**
- The image client gets its own explicit TLS configuration. The process default stays the one of §2, and no other client may take this configuration.
- Tests with real handshakes: an RSA 2048 chain is accepted by the image client and refused by the Agent's other clients; RSA 1024, SHA-1, P-256 and P-384 (as the site's key and as an issuer's), a wrong name and an unknown issuer are refused by the image client; bytes that do not match the digest are never used.
- The address, redirect, proxy, size and time rules of the client do not change.

**Alternative C (not recommended).** Keep §2 without exception. Since no public authority issues Ed25519 certificates, a customer could then only use images from a mirror that the provider trusts by name, with `OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT` (PR #1611). Every provider would have to run or choose such a mirror, on a public address, and the same VM order would work with one provider and fail with the next. It protects the URL better, and not the image, which the digest already protects. The setting stays available either way.

**Test consequence.** Suite 108 serves its image from its own server with an Ed25519 certificate. It does not cover public image hosts: only the two downloads above do.
