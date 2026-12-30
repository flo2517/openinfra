# ADR-050: Post-quantum hybrid signatures (Ed25519 + ML-DSA)

## Status

Accepted (by the repository owner, in-session on 2026-12-08: « Yes, accept », in answer to "Do you
accept ADR-050 as written?"). Implementation is tracked in #262.

The owner requested this ADR in-session with « alors je veux pas de Ed25519 256 bits c'est pas
assez », then « Yes, write ADR-050 » after the hybrid Ed25519 + ML-DSA direction was proposed. The
owner added: « si la bloackchain actuel est trop restrictive on par sur une propre à nous » (if the
current blockchain is too restrictive, we build our own). §6 answers that question.

Acceptance "as written" settles the open questions on their proposed defaults:

| Open question | Decision (2026-12-08) |
|---|---|
| 1. Parameter sets | **ML-DSA-65 by default; ML-DSA-87 for validator, governance and CA keys.** |
| 2. Stage-0 priority | **Yes.** The hybrid HPKE KEM lands with #229 or before it, never X25519-only. |
| 3. Stage-3 licence (modifying smoldot) | **Deferred by design.** Stage 3 needs its own owner decision before any smoldot change; stages 0–2 do not depend on it. |
| 4. Stage-4 date | **Open until every identity has rotated.** Stage 4 needs its own owner confirmation. |

This ADR **extends** [ADR-048](048-no-nist-p256.md) and does not replace it. The ban on NIST curves
(P-256, P-384, P-521) stays. ML-DSA and ML-KEM are NIST *standards*, but they are lattice schemes, not
curves, and ADR-048 already allows ML-KEM through `X25519MLKEM768`.

## Context

### What "256 bits" means, and the actual threat

An Ed25519 key is 256 bits, but its security level is **about 128 bits**: roughly 2¹²⁸ operations to
forge a signature on a classical computer. That is the same level as AES-128 and higher than
RSA-3072. On classical hardware, Ed25519 is not the weak point.

The threat that justifies the owner's request is a **cryptographically relevant quantum computer**.
Shor's algorithm breaks every elliptic-curve scheme in polynomial time: Ed25519, sr25519, Ed448,
secp256k1 and the NIST curves alike. Moving to Ed448 (≈ 224-bit classical security) would therefore
not help against that threat, and this ADR does not do it.

The two quantum risks are different:

- **Confidentiality: "harvest now, decrypt later".** Ciphertext recorded today can be decrypted once
  a quantum computer exists. This is urgent for anything stored. TLS is already covered by ADR-048's
  `X25519MLKEM768`. ADR-045's HPKE spec envelope (X25519 only, `045:128`) is **not** covered, and it
  is stored.
- **Authenticity: forging signatures later.** A signature verified in a live handshake cannot be
  retro-attacked. A **long-lived key**, however, can be forged once it is broken: an Agent identity,
  a provider or tenant account, a validator or governance key, or a CA. The attacker then
  impersonates the key's owner from that day on. On-chain history signed by those keys also loses
  its evidential value.

### Where signatures are used today

- **Off-chain, Ed25519:**
  - Agent identity and the CompleteJoin challenge (`internal/providerjoin`);
  - mTLS leaf certificates and the dev CA (`internal/pki`, ADR-027, ADR-048);
  - the event log (`internal/eventlog/eventlog.go:234`);
  - frontend releases (`internal/frontendrelease`);
  - metering evidence (`internal/metering`, verified on-chain by `pallet-escrow`).
- **On-chain accounts and extrinsics:** the runtime's default `MultiSignature` (sr25519, ed25519,
  secp256k1) with `AccountId32`.
- **Consensus:**
  - Aura block authoring with sr25519 (`runtime/src/lib.rs:321`);
  - GRANDPA finality with ed25519, hard-coded by `app_crypto!(ed25519, GRANDPA)` in
    `sp-consensus-grandpa`.
  - The Agent's embedded light client (smoldot, ADR-044) verifies both.
- **P2P:** libp2p peer IDs (Ed25519) and the Noise handshake (X25519).

### Library support, checked on 2026-12-08

- **Go:** `crypto/mldsa` (FIPS 204, ML-DSA-44/65/87) is in the standard library from **Go 1.27**.
  It is documented for Go 1.27.x and is **not** in go1.26.12's std (checked; erratum below). Go 1.26
  does ship `crypto/hpke` with X-Wing (`MLKEM768X25519`, KEM `0x647a`) and `crypto/mlkem`, which is
  enough for stage 0. The repo pinned `go 1.25.0`, so toolchain bumps are required: ≥ 1.26 for
  stage 0, ≥ 1.27 for stage 1.
  - `crypto/tls` has an ML-DSA signature-verification path in recent sources, TLS 1.3 only.
  - **The first Go release that ships it is not yet confirmed.** The implementation must verify it
    before relying on it.
- **Rust:** both crates are already in this workspace's lockfile.
  - `aws-lc-rs` 1.18 exposes `ML_DSA_{44,65,87}` signing and verification.
  - `rustls` 0.23.46 and `rustls-webpki` 0.103.15 carry the ML-DSA TLS signature schemes
    (`0x0904`–`0x0906`, per draft-ietf-tls-mldsa) and certificate verification through aws-lc-rs.
- **Substrate:**
  - `MultiSignature` has no post-quantum variant, but the runtime's signature type is a runtime
    choice (`UncheckedExtrinsic<_, _, Signature, _>` with `Signature: Verify`).
  - Aura's client is generic over `P: Pair`.
  - GRANDPA's key type is fixed to ed25519.

Sizes: ML-DSA-65 has a 1,952-byte public key and a 3,309-byte signature. ML-DSA-87 has 2,592 and
4,627 bytes. Ed25519 has 32 and 64 bytes.

## Decision

### 1. The scheme: a composite hybrid signature

Every long-lived OpenInfra identity signs with a **composite Ed25519 + ML-DSA** signature. A signature
is valid **only if both components verify**.

- **Construction.** Both components sign the same message under a composite domain prefix
  (`openinfra-composite-v1\0` ‖ parameter-set id ‖ message). This prevents stripping one component and
  replaying the other as a stand-alone signature. The design follows the IETF LAMPS composite ML-DSA
  draft; the exact byte layout is fixed by the implementing PR.
- **Public key.** `ed25519_pk ‖ mldsa_pk`. The identity's short id (account id, provider id) is
  `blake2_256` of that concatenation.
- **Why hybrid rather than ML-DSA alone.** Forging requires breaking **both**: Ed25519 (classical,
  well understood) and ML-DSA (post-quantum, newer). Security is that of the stronger component
  against each adversary. This is the same reasoning as ADR-048's `X25519MLKEM768`.
- **Parameter sets** (open question 1):
  - **ML-DSA-65** (NIST category 3, ≈ AES-192) by default;
  - **ML-DSA-87** (category 5, ≈ AES-256) for validator, governance and CA keys, which are few,
    long-lived, and the most valuable to forge.

### 2. Confidentiality first: ADR-045's HPKE envelope

The stored spec envelope (ADR-045 §3) moves from X25519-only HPKE to a **hybrid X25519 + ML-KEM-768
KEM**: the IETF HPKE post-quantum KEM work, or X-Wing. The provider's published encryption key
becomes the hybrid public key.

This is **stage 0**, ahead of every signature change, because harvested ciphertext is the only
quantum risk that is already being incurred today. If no audited library offers the hybrid HPKE KEM
when #229 is implemented, #229 ships with the hybrid construction specified, and the implementing PR
names the library it chose. It does not ship X25519-only and promise an upgrade later.

### 3. Off-chain signatures (stage 1)

- **Composite signatures** replace Ed25519 on:
  - the Agent identity and the CompleteJoin challenge;
  - metering evidence;
  - event-log entries;
  - frontend releases.
- **Verification** uses Go `crypto/mldsa`, which needs a toolchain bump to ≥ 1.27, and `aws-lc-rs` on
  the Agent.
- **Migration** is dual-accept: verifiers accept the legacy Ed25519 form **and** the composite form
  until stage 4. Identities rotate through ADR-049's on-chain old→new link, so a rotation is signed by
  the old key and cannot be hijacked.
- **mTLS.** The TLS handshake keeps ADR-048's Ed25519 certificates for now. Authentication is bound
  to the composite identity at the application layer: CompleteJoin and every Agent↔Control-Plane
  session sign a challenge that includes the **TLS exporter value** (RFC 9266 channel binding) with
  the composite key. A future quantum forger of the Ed25519 CA therefore still cannot impersonate a
  provider.
  - ML-DSA certificates in the handshake itself are adopted once both Go and rustls ship them in a
    stable release (rustls already does). That change is not tied to this ADR's acceptance.

### 4. On-chain accounts and extrinsics (stage 2)

- **Signature type.** The runtime's `Signature` becomes OpenInfra's own enum:
  - it keeps the existing variants during migration;
  - it adds `Composite65(ed25519::Signature, MlDsa65Signature)` and `Composite87(..)`;
  - it implements `Verify` and `IdentifyAccount`, with the account id derived as in §1.
- **Verification** runs through a **node host function** (`runtime_interface`) backed by
  `aws-lc-rs`: it is fast, and the node already links aws-lc-rs via rustls.
  - A pure-Rust `no_std` fallback is kept for the runtime's own tests.
  - The host function must be deterministic and versioned like any host function.
  - Adding it is a node and runtime release, with `spec_version` and `transaction_version` bumps.
- **Fees and limits.** A composite extrinsic is about 3.4 KB larger. ADR-046's length fee prices this
  automatically. `MaxEncodedLen` bounds and block-length limits are re-checked, and
  `frame_benchmarking` gains the composite-verification weight (with #253).
- **Account migration.** ADR-049's rotation link moves each account to a composite key. Validator and
  governance keys go first, since they get the strongest parameter set. Stage 4 removes the legacy
  variants from what the runtime accepts for **new** signatures.
- **Dependent ADRs.** ADR-045 tenant signatures, ADR-044 `confirm_deployed_by_provider` and ADR-049
  governance all inherit this automatically, because they sign extrinsics.

### 5. Consensus (stage 3)

- **Aura.** Its client is generic over `Pair`, so a composite `Pair` (an `app_crypto` key type with a
  keystore entry) can replace sr25519 authoring keys **without forking Aura**. This must be verified
  against the current `sc-consensus-aura` before stage 3 starts.
- **GRANDPA.** Its key type is fixed to ed25519. Making finality post-quantum requires **forking
  `sp-consensus-grandpa` and `sc-consensus-grandpa`** with a composite `AuthorityId`. The fork is
  pinned and kept minimal: only the key and signature types change, and rebases follow upstream.
- **smoldot.** The Agent's light client verifies GRANDPA justifications and Aura seals, so it must
  verify composite signatures too. **Modifying smoldot changes ADR-044's licence position**: that
  amendment allows smoldot only as an unmodified, pinned crates.io dependency. Stage 3 therefore needs
  its own licence decision (open question 3).
- **libp2p.** Peer IDs (Ed25519) and Noise (X25519) stay as they are. Chain data is public, so
  harvest-now-decrypt-later does not apply. A forged peer ID enables eclipse attempts, not forged
  blocks, because blocks and justifications carry composite signatures after this stage. This is
  recorded as a residual.

### 6. Why not a chain of our own

The owner asked whether OpenInfra should build its own blockchain if Substrate is too restrictive.
**This ADR recommends not to, and explains why.**

- **Substrate is restrictive in exactly two places: GRANDPA's key type and smoldot.** The runtime's
  signature type is ours to choose (§4), Aura is generic (§5), and host functions are ours to add.
  Forking two consensus crates gives a chain whose consensus keys are our own. It keeps the parts
  that are hard to rebuild and still need years of hardening:
  - block production and fork choice;
  - finality and its safety proofs;
  - sync and the storage trie;
  - forkless runtime upgrades;
  - the light client;
  - P2P.
- **A chain built from scratch** would rebuild all of the above to change what is, in practice, one
  type parameter and one verification function. The post-quantum part is a small fraction of a
  blockchain. The rest is where new chains fail: consensus bugs, finality bugs, sync attacks.
- **Re-evaluation trigger.** If the GRANDPA fork (§5) proves unmaintainable, a new ADR re-opens the
  question:
  - for example, when an upstream change cannot be rebased within one release cycle;
  - or when the smoldot licence decision is negative.

  The re-opened ADR compares a different finality gadget inside Substrate against a different
  framework. "Our own chain" stays an option of last resort, chosen on evidence, not a default.

### 7. Rollout and rollback

| Stage | Scope | Gate |
|---|---|---|
| 0 | Hybrid HPKE KEM for ADR-045's envelope; Go toolchain ≥ 1.26 | Lands with or before #229 |
| 1 | Composite off-chain signatures, dual-accept; TLS channel binding; Go toolchain ≥ 1.27 (`crypto/mldsa`) | After stage 0 |
| 2 | Composite runtime signatures (host function), account rotation via ADR-049 | After #253 benchmarks; with ADR-046 fees |
| 3 | Composite Aura keys; GRANDPA fork; smoldot verification | Separate licence decision (OQ3) |
| 4 | Stop accepting legacy Ed25519/sr25519 **new** signatures on every surface | All identities rotated |

Each stage is reversible until stage 4: dual-accept means rolling back a stage only stops issuing
composite signatures. Stage 4 is the one-way step and needs its own confirmation.

## Tests required

1. **Composite construction:**
   - a signature verifies only if both components verify;
   - stripping either component, or replaying one alone as a stand-alone Ed25519 or ML-DSA signature,
     fails because of the domain prefix;
   - an ML-DSA-65 signature never verifies against an ML-DSA-87 key, and the reverse.
2. **Cross-language vectors:** Go and Rust produce and verify the same composite signatures on fixed
   test vectors (seeds, messages, expected bytes).
3. **Hybrid HPKE:** a round trip works, and decryption fails if either the X25519 or the ML-KEM share
   is tampered with.
4. **Channel binding:** a CompleteJoin challenge signed on one TLS session is rejected when presented
   on another (exporter mismatch).
5. **Runtime:**
   - a composite-signed extrinsic is accepted;
   - one with a corrupted ML-DSA half is rejected;
   - the account id derivation is stable;
   - the composite verification weight is benchmarked;
   - legacy variants are still accepted before stage 4 and rejected after it.
6. **Rotation:** an ADR-049 old→new link from an Ed25519 key to a composite key is accepted. A link
   not signed by the old key is rejected.
7. **Consensus (stage 3):** a composite-keyed dev chain authors and finalizes, and the light client
   verifies the composite justifications.

## Out of scope

- Ed448: it gives no protection against the quantum threat (Context).
- SLH-DSA (hash-based) signatures. It is a valid, more conservative alternative to ML-DSA (FIPS 205),
  but its signatures are much larger (≈ 8–50 KB). It can be revisited for the few CA and governance
  roots.
- Post-quantum libp2p transports (residual, §5).
- Browser-facing HTTPS certificates. They follow the browsers (ADR-048's RSA exception).

## Consequences

- **Cost:**
  - each composite signature is about 3.4 KB (or 4.7 KB with ML-DSA-87) instead of 64 bytes;
  - on-chain storage and bandwidth grow accordingly, and ADR-046's length fee passes the cost on;
  - verification is slower than Ed25519, which the benchmarks bound.
- **Maintenance:** stage 3 means owning a GRANDPA fork and a smoldot change.
- **Security:** long-lived identities and stored ciphertext stop depending solely on elliptic curves.
  Forgery requires breaking both Ed25519 and ML-DSA.
- **AGENTS.md:** at acceptance, its security rule gains one line: long-lived identities use the
  composite Ed25519 + ML-DSA scheme of ADR-050; stored encryption uses a hybrid ML-KEM KEM.

## Open questions (settled at acceptance; see Status)

1. **Parameter sets:** ML-DSA-65 by default and ML-DSA-87 for validator, governance and CA keys? Or
   ML-DSA-87 everywhere, which is stronger but adds about 1.3 KB more per signature?
2. **Stage-0 priority:** move the hybrid HPKE KEM ahead of the rest of #229, as proposed?
3. **Stage 3 licence:** smoldot must be modified to verify composite consensus signatures. Accept a
   **modified** GPL-3.0 + Classpath dependency, publishing our changes as required? Or keep the Agent
   on an unmodified smoldot and verify finality another way?
4. **Stage 4 date:** leave it open until every identity has rotated, as proposed? Or set a deadline?

## Verification

Checked before writing, on `origin/main` at the time of the PR:

- `blockchain/runtime/src/lib.rs:321` and `:819-823`: Aura `AuthorityId = sr25519`.
- `sp-consensus-grandpa` 30.0.0, `src/lib.rs:45-47`: `app_crypto!(ed25519, GRANDPA)`.
- `sc-consensus-aura`: the import and worker paths are generic over `P: Pair`.
- `sp-runtime` 48.0.0, `src/lib.rs:283`: `MultiSignature` has the variants Ed25519, Sr25519, Ecdsa and
  Eth, with no post-quantum variant.
- `aws-lc-rs` 1.18.0, `src/signature.rs:1160-1181`: `ML_DSA_{44,65,87}` verification and signing.
- `rustls` 0.23.46: `enums.rs:518-520` defines the scheme codepoints, and
  `crypto/aws_lc_rs/sign.rs:415-428` provides signing.
- `rustls-webpki` 0.103.15, `src/aws_lc_rs_algs.rs:58+`: ML-DSA certificate verification.
- `control-plane/go.mod`: `go 1.25.0`. The local toolchain is go1.25.1, which has no `crypto/mldsa`.
  - **Erratum (2026-12-08, PR #266 review):** the original text read the package source's "available
    if using v1.26.0 or later" note as a release statement. `go doc crypto/mldsa` under go1.26.12
    reports "not in std", so the first release is Go 1.27
    ([pkg.go.dev/crypto/mldsa](https://pkg.go.dev/crypto/mldsa) documents 1.27.x). `go doc crypto/hpke
    MLKEM768X25519` resolves under go1.26.12.
  - Stage 0's library choice, named by its implementing PR (#266) as §2 requires: Go 1.26 std
    `crypto/hpke` X-Wing. The Agent's Rust counterpart must pass the same vectors.
  - The `crypto/tls` ML-DSA path is in recent sources ([auth.go](https://go.googlesource.com/go/+/686bbb7f9a4a042cdea9877c7ca05875d7f2e793/src/crypto/tls/auth.go)),
    but its first release is unconfirmed.
- `docs/adr/045-*.md:128-132`: the HPKE envelope is X25519-only.
- `control-plane/internal/eventlog/eventlog.go:234`: event-log entries are Ed25519.

## Stage 1 implementation notes (composite primitive, issue #262)

The first stage-1 slice fixes the byte layout that §1 left to the implementing PR. It adds the primitive
and the toolchain bump only; the surfaces in §3 (Agent identity and CompleteJoin, metering, event log,
frontend releases) and the TLS channel binding follow in their own PRs, each dual-accept.

- **Toolchain.** `control-plane/go.mod`, the Dockerfile base image and CI move to Go 1.27.5, the first
  line that ships `crypto/mldsa` (erratum above). The protocol job keeps its own pinned Go, since it
  never builds this code.
- **Libraries.** Go: `crypto/ed25519`, `crypto/mldsa` and `golang.org/x/crypto/blake2b`
  (`control-plane/internal/compositesig`). Rust: `aws-lc-rs` ML-DSA, `ed25519-dalek` and `blake2-rfc`
  (`provider-agent/crates/agent-core/src/composite.rs`). No new third-party signature code is added.
- **Signed message.** Both components sign
  `M' = "openinfra-composite-v1\0" ‖ paramset (1 byte) ‖ len(ctx) (u16 big endian) ‖ ctx ‖ message`.
  `paramset` is 1 for Ed25519 + ML-DSA-65 and 2 for Ed25519 + ML-DSA-87. The ML-DSA component uses pure
  mode with an empty FIPS 204 context, so any FIPS 204 implementation interoperates.
- **Surface context (`ctx`).** This is the one addition to §1's construction. Every surface passes its
  own non-empty label of at most 255 bytes (for example `openinfra/metering/v1`), so a signature made
  for one surface never verifies on another. It is part of the signed bytes, not of the key or the
  signature, so it costs nothing on the wire.
- **Public key, signature, seed.**
  - Public key: `ed25519_pk (32) ‖ mldsa_pk` (1984 bytes for -65, 2624 for -87). The parameter set is
    implied by the length.
  - Signature: `ed25519_sig (64) ‖ mldsa_sig` (3373 bytes for -65, 4691 for -87).
  - Seed: `ed25519_seed (32) ‖ mldsa_seed (32)`.
  - Short id: `blake2b-256(public key)`, as in §1.
- **Verification.** Both components always run, and every failure returns one uniform error, so a
  caller learns nothing about which half failed. The Rust verifier uses `verify_strict` for Ed25519.
- **Vectors.** `provider-agent/crates/agent-core/testdata/composite-signature-crosslang.json` holds three
  rows (ML-DSA-65 with a short and an empty message, ML-DSA-87 with a binary message). Each row carries
  a Go signature (deterministic ML-DSA) and a Rust signature. Both suites verify both signatures, and
  the Go suite reproduces the Go signature byte for byte. Tests 1 and 2 of "Tests required" are covered
  here; tests 4 and 6 belong to the following slices, and 3 and 7 are outside stage 1.

### Stage 1, slice 2: Agent identity and the CompleteJoin challenge

- **Identity model.** The composite identity is built on the existing Ed25519 identity key: the
  Ed25519 half of the composite public key **is** the Agent's identity key. The provider id
  (`sha256` of that key) and the on-chain account therefore do not change, and no chain or Control
  Plane record is re-keyed. §1's `blake2_256(ed ‖ mldsa)` short id is the composite key's own id and
  becomes the account id at stage 2, with ADR-049's rotation link. The ML-DSA seed is a second file
  next to the Ed25519 key (`<key_path>.mldsa`, mode 0600, created once and kept until
  a key rotation replaces both halves: ADR-045 Amendment 9 §3).
- **Protocol.** `BeginJoinRequest.composite_public_key` and `CompleteJoinRequest.composite_signature`
  are additive optional fields. The Agent announces the 1984-byte Ed25519 + ML-DSA-65 key at
  BeginJoin; at CompleteJoin it signs the same bytes as the legacy signature
  (`"openinfra-join-v1\0" ‖ nonce`) under the context `openinfra/join/v1`. The legacy
  `challenge_signature` stays required, so an Agent that rolls back, or a Control Plane that predates
  this slice, keeps working in both directions.
- **Control Plane rules.**
  - A composite key must be ML-DSA-65 and start with the identity key.
  - If one was announced, the composite signature is required and both halves must verify.
  - A composite signature without an announced key is refused.
  - The key is stored with the provider (migration 000026; the schema also refuses a key whose first
    32 bytes are not the identity key).
  - A later join cannot replace a registered composite key (`FailedPrecondition`): that is a
    rotation, which belongs to ADR-049's signed old→new link. A legacy join keeps the registered key.
- **Not in this slice.** Heartbeats and the other Agent↔Control-Plane messages are still Ed25519, and
  downgrade protection (refusing a legacy join for a provider that already has a composite key) is a
  stage 4 rule, since dual-accept must stay reversible until then. The RFC 9266 channel binding (test 4)
  is slice 6, below.

### Stage 1, slice 3: metering evidence

- **Protocol.** `GetUsageSummaryResponse.composite_signature` is an additive optional field: the
  Agent's composite signature over the same canonical bytes as `signature`, under the context
  `openinfra/metering/v1`, by the composite identity registered at join (slice 2).
- **The Ed25519 signature stays required.** pallet-escrow verifies it on-chain, and the chain only
  moves to composite signatures at stage 2. Composite evidence therefore cannot weaken the settlement
  path; it adds an off-chain audit trail that survives a forger of the Ed25519 key.
- **Control Plane rules.**
  - A composite signature, when the provider has a registered composite key, must verify on both
    halves, or the evidence is refused (`invalid_signature`, recorded as a rejection).
  - A verified composite signature is stored with the evidence (`metering_evidence.composite_signature`,
    migration 000027).
  - A composite signature that cannot be checked yet (the provider has not re-joined, so no key is
    registered) is ignored and never stored; the evidence is accepted on its Ed25519 signature.
  - Evidence with no composite signature is still accepted, even for an upgraded provider, so an
    Agent rollback keeps billing.
- **Idempotency.** The evidence hash covers the canonical bytes only, so a retry that differs only by
  the composite signature is the same duplicate; the first stored copy wins.

### Stage 1, slice 4: the event log

- **Entry.** `Entry.CompositeSignature` (3373 bytes for ML-DSA-65) is the composite signature over the
  same `SignedBytes` as the Ed25519 `signature`, under the context `openinfra/eventlog/v1`, by the
  composite key whose Ed25519 half is `signer_public_key`. It is **not** part of `event_id` or of
  `SignedBytes`, so a legacy replica and a composite replica of the same event agree on its identity,
  and a log may switch a signer to composite in the middle of a chain.
- **Signer.** The Control Plane's event-log signer is the bridge account. `Registrar` gets an optional
  composite identity: the bridge-account Ed25519 key plus a 32-byte ML-DSA seed read from
  `<SUBSTRATE_SIGNER_KEY_FILE>.mldsa` (`.gitignore` covers `*.mldsa`).
  - A missing seed is created once, mode 0600: written to a temporary file, fsynced, hard-linked into
    place (which fails rather than replace a seed that appeared meanwhile), then the directory is
    fsynced, so a crash cannot leave a short or empty seed file.
  - An existing seed is refused unless it is exactly 32 bytes, a regular file, and has no group or
    other permission bits (checked on the opened file, not on the path): a loosely protected seed is
    treated as already disclosed rather than used.
  - If the seed cannot be read, created or accepted (for example a read-only secret mount), the
    Control Plane logs a warning and keeps signing Ed25519 only.
  - The ML-DSA seed is as sensitive as the bridge key and belongs in the same secret store.
- **Verification.** `VerifyEntryWith`, `VerifyChainWith` and `VerifyChainFromWith` take a
  `CompositeKeys` resolver (Ed25519 signer key to composite public key). A composite signature whose
  signer has a resolvable key must verify on both halves, and the key must start with the entry's own
  signer key, or the entry is refused (`ErrInvalidCompositeSignature`). One whose signer has no listed
  key cannot be checked and is ignored. `VerifyEntry` and `VerifyChain` are unchanged. The witness reads
  its trusted composite keys from `EVENTWITNESS_COMPOSITE_KEYS` and reports how many entries carried a
  composite signature and whether they were checked, so a witness without keys never looks as if it had
  verified them. The Control Plane logs its composite public key at startup for that purpose.
- **Storage and wire.** `event_log.composite_signature` (migration 000028, NULL for legacy rows, never
  rewritten) and `EventEnvelope.composite_signature = 15`; the portal log file carries it through but
  its projection still verifies Ed25519 only.
- **Provider-signed entries.** `AppendProviderSigned` knows only the expected Ed25519 signer, so it
  cannot check a composite signature and drops it before insert rather than storing an unverified one.
  Composite provider-signed events need a registered composite key in that path and are a later slice.

#### Slice 5: frontend releases

- **What is signed.** The release manifest (ADR-037) gains an optional `composite_signature` (hex), over
  the same `SigningMessage(manifest_sha256, cid)` as the Ed25519 `signature`, with context
  `openinfra/frontendrelease/v1`. Like `signature` it is outside the content hash, so `manifest_sha256` and
  `release_id` do not change. It lives in `manifest_json`; no migration is needed.
- **Identity.** The release-signing key is a standalone Ed25519 key, not a provider or chain key. The
  composite key is built on it, with a 32-byte ML-DSA-65 seed at `<key>.mldsa` (0600, never overwritten,
  refused if group or other bits are set). `frontendrelease keygen` creates both and writes
  `<key>.composite.pub.hex`. `sign` and `rollback` add the composite signature whenever the `.mldsa`
  file exists, and `SignComposite` refuses a key whose Ed25519 half did not sign the manifest. The seed
  file helpers moved to `compositesig` (`ReadSeedFile`, `LoadOrCreateSeedFile`, `CreateSeedFile`) and the
  event-log registrar now uses them.
- **Verification is opt-in per deployment, and then strict.** This is the one surface where the verifier
  holds a deploy-time trust anchor instead of a key a peer registered. `FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY`
  (hex, ML-DSA-65, Ed25519 half equal to `FRONTEND_RELEASE_PUBLIC_KEY`, otherwise startup fails) turns
  `frontendrelease.VerifyWith` into "both signatures, or refuse", for `/.well-known/openinfra-frontend`,
  the CORS allowlist and `Publish`; the CLI's `verify` and `publish` take `-composite-pubkey`. Because
  the operator chose to set that key, a manifest with the composite signature stripped is refused rather
  than downgraded: for this surface the downgrade window below is closed as soon as the operator sets the
  key, and stays open (unchanged behaviour) where they have not.

#### Slice 6: TLS channel binding (RFC 9266)

- **What is bound.** The join composite signature. With `CompleteJoinRequest.tls_channel_binding = true`
  it is made under the context `openinfra/join-tls/v1` over `"openinfra-join-v1\0" ‖ nonce ‖ E`, where `E`
  is the 32-byte TLS exporter value of the connection carrying the call (label
  `EXPORTER-Channel-Binding`, empty context, TLS 1.3 only). The Control Plane recomputes `E` from its own
  side of the connection (`pki.ChannelBinding`, from the gRPC peer's TLS state) and verifies against that,
  so a challenge signed on one TLS session is refused on any other (`Unauthenticated`). The legacy Ed25519
  signature is unchanged and still unbound.
- **Negotiation, so mixed versions keep working.** `BeginJoinResponse.tls_channel_binding_supported` is true
  only when that very connection is a TLS 1.3 session the Control Plane terminates. An Agent binds only
  when it is true and it knows its own exporter value; against a Control Plane that predates the field, or
  in plaintext `--dev`, it sends the unbound form of slice 2. A request that sets the flag on a connection
  with no exporter is refused (`FailedPrecondition`), and so is the flag without a composite key
  (`InvalidArgument`). Flipping the flag on a signature in either direction fails verification.
- **Agent.** TLS terminated by tonic hides the stream, so the join connection (and only it) is built with
  `channel_binding::BoundTlsConnector`, a tokio-rustls client with the same policy as before (the
  Control Plane CA as the only root, the same client identity, TLS 1.3, the ADR-048 crypto provider,
  HTTP/2 ALPN; an empty CA file is refused) that records the exporter of each connection it opens.
  The value is read after BeginJoin, so it belongs to the connection that carried BeginJoin and carries
  CompleteJoin. Heartbeats and every other Control Plane call still use tonic's own TLS.
- **Checked against the other implementation.** A tonic client through `BoundTlsConnector` and a real
  Go gRPC server using `pki.ChannelBinding` derived the same exporter value on one session (checked
  once by hand; the committed tests pin each side against its own peer, Go to Go and Rust to Rust).
- **Not in this slice.** Heartbeats and the other session messages are not composite-signed yet, so there
  is nothing on them to bind. Binding the legacy Ed25519 signature would change what old Control Planes
  accept. A deployment that terminates TLS in front of the Control Plane (a proxy) has no matching
  exporter on the Control Plane side and keeps the unbound form. The unbound form is accepted until
  stage 4, like every other legacy form (next section).

### The downgrade window (all stage 1 surfaces)

Stage 1 is dual-accept on purpose, so that every slice stays reversible: a verifier accepts the legacy
Ed25519-only form and the composite form. The consequence, stated explicitly: **a signer that has
registered a composite key can still produce, and a verifier will still accept, an Ed25519-only
signature on every stage 1 surface** (join challenge, metering evidence, event-log entries, and the
later surfaces). Anyone who can forge the Ed25519 key, which is the quantum threat this ADR exists for,
can therefore present a legacy signature for an identity that has already upgraded (frontend releases are the exception once the
operator configures `FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY`, see slice 5). The composite
signatures stage 1 adds protect the evidence an honest upgraded signer produces (it stays checkable and
unforgeable after the Ed25519 key falls), not against a downgrade.

That window closes at **stage 4**, and only there: when every identity has rotated, verifiers stop
accepting an Ed25519-only signature for any identity that has a registered composite key (and then for
any identity at all). Stage 4 is one-way and needs its own owner confirmation. Closing it earlier, per
identity, was considered and rejected for stage 1 because it breaks the rollback this ADR promises: an
Agent or Control Plane restored to a previous binary would stop being accepted. Until stage 4, the
mitigation is that a registered composite key cannot be replaced by a join (a rotation needs ADR-049's
signed old to new link), and that every verifier that sees a legacy signature for an upgraded identity
may log it, which is the signal an operator needs to measure when stage 4 is safe.
