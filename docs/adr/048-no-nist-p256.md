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

## Amendment 1: public image hosts (Proposed)

Status: Proposed, for the repository owner. Not in force until accepted. Security reviews the text before the owner decides.

**Scope.** This amendment changes one client only: the TLS client that fetches a VM image from the URL a customer names (`provider-agent/crates/agent-executor/src/vm/image.rs`). It changes nothing for the Agent's other connections (mTLS, the Control Plane, the chain, the operator node, the dashboard), which keep §1 and §2 as written, including the ED25519-only signature rule.

**What the client may verify, and only for that client:**
- handshake signatures: RSA-PSS with SHA-256, with RSA keys of 2048 bits or more;
- certificate chains: RSA with SHA-256, keys of 2048 bits or more, and ECDSA on the P-384 curve for an intermediate or root certificate only, never a leaf key the Agent holds or generates;
- P-256 and P-521 stay prohibited everywhere, and the Agent generates no RSA or P-384 key.

**Why.** Four public image hosts were read on 25 Dec 2026 from a CI runner (`/mnt/project-files/audit-341/image-tls-facts-2026-12-25.md`). Each one serves TLS 1.3 to a normal client and fails the handshake when the offer is ED25519 only (alert 40). Their chains are RSA 2048 (Let's Encrypt), or RSA 4096 with an ECDSA P-384 intermediate (DigiCert, on the Fedora host). An RSA 3072 floor would not reach the Ubuntu, Debian or GitHub hosts.

**Why this is bounded.** The image's content is never trusted through TLS. The lease carries the image's sha256 digest, and the Agent checks the downloaded file against that digest before it uses a byte. A TLS failure, or a wrong certificate, can only stop a fetch; it cannot change which image runs.

**What stays exposed.** The host name and the URL of the image are visible to the network path and to the site. The download's size and timing are visible too. The fetch is made by the provider's Agent, which the site can see. None of this exposes the Agent's keys or the lease.

**Alternative C (not chosen here).** Refuse public image URLs. Customers then use an image from a provider's own mirror with an Ed25519 certificate, which an operator names with `OPENINFRA_AGENT_VM_IMAGE_TRUST_ROOT` (PR #1611). Nothing in §2 changes, but public Ubuntu, Debian and Fedora images cannot be used.

**Test consequence.** Suite 108 serves its image from its own server with an Ed25519 certificate. It does not cover public image hosts. Public hosts are covered only by a run under this amendment, once accepted.
