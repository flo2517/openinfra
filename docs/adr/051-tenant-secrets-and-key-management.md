# ADR-051: Tenant secrets and key management

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). This acceptance does not authorize implementation: every gate named in the Decision section still applies. This document changes no code.
Refs #344.

It is not one of the gates named in ADR-012 §6 or ADR-043 §5. It answers issue #344, which asks for
the key-management half of ADR-012 §3's **Secrets** data class: a tenant-held key hierarchy, live
rotation of a secret for a running workload, and the volume and backup keys of #58 and #59.

**Numbering note.** `051` follows ADR-050 (accepted) in submission order.

## Context

### What #344 asks

Issue #344 asks for an ADR covering:

1. a tenant key hierarchy: a master key held in the tenant's wallet, and data keys derived from it,
   using algorithms that conform to ADR-048 and ADR-050;
2. update and rotation of a secret for a workload that is already running, delivered through a
   signed mailbox;
3. volume keys (#59) and backup keys (#58) managed by the same mechanism;
4. an optional threshold-sharing mode, so that no single provider holds a key.

Its acceptance criteria are: a secret can be rotated without a full restart of the service, and no
plaintext secret is on chain or held by any provider other than the one running the workload.

### What exists today, read from source

**No secret field exists in any workload contract.**

- `WorkloadDefinition` (`protocol/proto/openinfra/shared/v1/shared.proto:107-113`) has workload id,
  profile, requirements, constraints and duration. It has no environment or secret field.
- `DeployRequest` (`protocol/proto/openinfra/agent/v1/agent.proto:82`) carries the image, limits,
  lease end, runtime, VM and volumes (`:135`) and the port security context (`:160`). It has no
  environment or secret field.
- ADR-045 §2 reserves a field for environment and secret material in `WorkloadSpec`. No code
  implements it yet.

**Tenant payloads are stored in plaintext.**

- `control-plane/migrations/000004_workloads.sql:5` stores `definition bytea NOT NULL`, the tenant's
  request blob, without encryption.
- `control-plane/internal/workloadapi/postgres.go:114-117` says that this blob "can carry
  tenant-private fields", and that "no production caller populates private fields today".

**The envelope primitive already exists, and it is hybrid.**

- The Agent's HPKE is base mode over the X-Wing KEM (ML-KEM-768 with X25519), with HKDF-SHA256 and
  ChaCha20-Poly1305: `provider-agent/crates/agent-chain/src/hybridkem.rs:1-16`. The public key is
  1216 bytes (`:69`). The envelope `info` is `openinfra-spec-envelope-v2\0 ‖ genesis ‖ lease_id`
  (`:89`, `:254-259`).
- The Go mirror is `control-plane/internal/hybridkem/hybridkem.go` (`Seal` at `:303`, `Open` at
  `:334`) with `envelope_info.go:24`. It uses the standard library's `crypto/hpke` and `crypto/mlkem`
  (`hybridkem.go:4-6`). `control-plane/go.mod:3` pins `go 1.26.12`.
- So ADR-050 §2 (stage 0, hybrid HPKE for the spec envelope) is already in code. **ADR-045 §3's text
  still says X25519-only** (ADR-045 line 139). The code does not match that text. This ADR does not
  amend ADR-045; see Open questions.

**The provider's encryption key and mailbox already exist.**

- The Agent generates a 32-byte X-Wing seed in a file named `encryption.key`, written with mode 0600
  (`provider-agent/crates/agent-chain/src/encryption.rs:33-37`, `:111`). A present file of the wrong
  length is refused, never overwritten (`:36-38`).
- The public half is published with `set_encryption_key` (`blockchain/pallets/provider-registry/src/lib.rs:711-715`)
  and stored in `EncryptionKeys` (`:370`). Rotation overwrites it. The deposit is held, and no
  removal path exists (`:218-220`).
- The mailbox (`control-plane/cmd/mailbox/main.go:1-31`, package `control-plane/internal/mailbox`)
  holds envelopes in memory (`mailbox.go:196-200`, a map keyed by lease id). It caps envelopes at
  256 KiB (`mailbox.go:105-106`). It accepts a PUT only with the lease consumer's signature
  (ADR-045 Amendment 1). The signature is Ed25519 or Sr25519 only
  (`control-plane/internal/envelopesig/envelopesig.go:27`, `:81` digest, `:100` sign, `:115` verify).
  The mailbox header says it "holds no keys, signs nothing, and has no authority over the chain".

**Long-lived keys are plaintext on disk.**

- The Agent identity key is a raw 32-byte file, created with mode 0600 and no encryption
  (`provider-agent/crates/agent-core/src/identity.rs:52-63`).
- The tenant's wallet seed is a plaintext 32-byte Ed25519 file (`control-plane/cmd/tenantctl/main.go:86`).
- The Agent's local state is a sled database (`provider-agent/crates/agent-core/src/local_state.rs:317`)
  holding serde_json `WorkloadRecord` values. Nothing in it is encrypted.
- No ML-DSA code exists in the repository. `zeroize` appears only as a transitive lockfile entry
  (`provider-agent/Cargo.lock`). No `provider-agent/crates` source uses it directly.

**The only stored-encryption code is X25519-only, and it is not on any write path.**

- `control-plane/internal/eventlog/encryption.go:62-71` implements `EncryptPayload` as X25519 ECDH
  plus AES-256-GCM. Its own comment (`:29-38`) says no real write path calls it.
- ADR-050 and AGENTS.md forbid new stored encryption that is X25519-only. This function must not be
  reused for secret material as it stands.

**There is no threshold sharing and no volume or backup encryption.** A search of the code for
Shamir, threshold secrets, LUKS and dm-crypt found nothing. The volume and backup work is in
#58/#59 and in ADR-034 and ADR-037, which are not implemented here.

**The chain holds no secret.** A lease stores the consumer, the `resource_hash` and the state.
`spec_hash` is the salted commitment of ADR-045 §2. The Agent checks the spec salt at
`provider-agent/crates/agent-api/src/specdelivery.rs:123-133`.

### The kill test

ADR-043 §2 defines K1–K9. This design touches **K2** (the tenant submits and funds a workload,
including its secret material), **K4** (the Agent deploys it), **K5** (a running workload keeps
running, and can have a secret rotated while it runs) and **K9** (only commitments are observable,
never values). It does not touch K1, K3, K6, K7 or K8.

The design must pass the kill test with **no Control Plane or Portal process running**. Delivery
uses the mailbox and Agent pull (ADR-044 Phase B). The Agent reads finalized chain state itself.

## Decision

### 1. Principles

- **P1. Tenant-owned, and plaintext in two places only.** A secret value exists in plaintext only
  at the tenant's client and inside the Agent that runs the workload, in that workload's mount. It
  is never in the Control Plane, on chain, in a mailbox, in a log, or in the Agent's sled database.
- **P2. No new Control Plane authority.** No origin, key or credential is added to the Control
  Plane. Secret delivery works with the Control Plane down. A custodial request (the v1 path, ADR-045
  §1) must not carry secret material: the Control Plane never sees a secret value.
- **P3. No new storage layer.** Secrets use only the existing Agent sled database (and only for
  commitments and version numbers, never values), the in-memory mailbox, and the existing PostgreSQL
  schema, unchanged. Any new database, KMS service, vault, key server or HSM needs its own ADR under
  ADR-012 §6. This ADR introduces none.
- **P4. Algorithms.** Any encryption to a key, at rest or in transit, uses X-Wing
  (hybrid X25519 + ML-KEM-768), as ADR-050 §2 requires. Chain accounts keep Ed25519 or sr25519
  (ADR-048, ADR-045 §1). Long-lived identities introduced here use the composite Ed25519 + ML-DSA
  signature of ADR-050 §1. No NIST curve is used anywhere (ADR-048).

### 2. Key hierarchy

| Key | Type | Held by | May appear | Lifetime and destruction |
|---|---|---|---|---|
| **Tenant secrets root (TSR)** | X-Wing key pair from a 32-byte seed the tenant's client generates. It is independent of the wallet key, for the same reason ADR-045 §3 keeps the provider's encryption key separate from its identity key. | Tenant only | Its public half is **never on chain**. It is sent to no one. | Until the tenant rotates it. Loss is unrecoverable (ADR-012 §4). |
| **Tenant secrets identity (TSI)** | Composite Ed25519 + ML-DSA-65 signing key (ADR-050 §1). | Tenant only | Its public half sits inside the sealed `WorkloadSpec`, so it is committed through `spec_hash`. | Rotated by a signed update (§4). |
| **Secret data key (DEK_v)** | Random 256-bit key per secret version. It is random, not derived, so that each version can be destroyed on its own. | Tenant, for history. The Agent holds only the plaintext value it was sent. | Only wrapped under TSR (HPKE X-Wing, info `openinfra-secret-wrap-v1\0`), in tenant-side history and in backups (#58). | Destroyed on erasure of that version. |
| **Provider encryption key** | X-Wing, ADR-045 §3 (existing). | Agent | Public half on chain (existing). | Rotation destroys the old seed, which makes every envelope sealed to it unreadable (ADR-045 §6). |
| **Volume key (#59)** | Random 256-bit key per volume. | Tenant. Delivered to the Agent in the sealed spec for the life of the lease. | Its wrapped form only, at storage nodes. | Destroying it is the erasure of the volume. Requires the storage ADR (Out of scope). |

**Why random keys, not derived keys.** The issue asks for derived data keys. Deriving every key
from one root ties all versions to one secret. A random DEK per version lets one version be erased
without touching the others, and lets the root be rotated by rewrapping. The root is the tenant's
master key; the DEKs are its children, wrapped under it, and nothing else is derived.

### 3. Initial delivery: the secret rides the existing spec envelope

- The tenant puts secret values and the TSI public key in the reserved secret section of
  `WorkloadSpec` (ADR-045 §2). The spec is committed with `spec_hash = sha256("openinfra-spec-v2\0" ‖ spec_bytes)`,
  which is salted. The chain therefore holds only that commitment, as ADR-012 §3 requires.
- The spec is sealed to the provider's X-Wing key with the ADR-045 §3 `info`. The Agent opens it,
  recomputes `spec_hash`, and refuses on mismatch (ADR-045 §3 step 4).
- **No new chain write.** No new extrinsic, no new storage item and no new `delivery` field is needed.
- **Custodial requests refuse secrets.** A v1 `schedule_workload` or Control Plane submission that
  carries secret material is rejected with an explicit error. It is never stored and never relayed.

### 4. Live rotation: signed secret updates for a running workload

A running workload receives a new secret version as a **SecretUpdate**:

- **Fields in the clear (to the mailbox):** `lease_id`, `secret_id = sha256(secret name)`,
  `version` (u64, strictly increasing per `(lease_id, secret_id)`), `not_after_block`, and the
  sealed `envelope`. The name itself is only inside the sealed payload.
- **Envelope:** HPKE X-Wing to the provider's key, with info
  `openinfra-secret-update-v1\0 ‖ genesis ‖ lease_id(u64 LE) ‖ secret_id ‖ version(u64 LE)`.
  An update sealed for one lease, secret or version cannot be replayed into another.
- **Signature:** a composite TSI signature (ADR-050 §1) over
  `sha256("openinfra-secret-update-sig-v1\0" ‖ genesis ‖ lease_id ‖ secret_id ‖ version ‖ not_after_block ‖ sha256(envelope))`.
  The domain prefix, the genesis and the deadline follow ADR-012 §4. The signature is verified by
  the mailbox before PUT, and again by the Agent.
- **Transport:** the same mailbox locators as ADR-045 §4, read from the lease's existing `delivery`
  argument. No new on-chain field is needed.
- **Agent acceptance, in order:**
  1. The Agent reads the lease's finalized state (ADR-044) and checks `not_after_block` against the
     finalized head.
  2. It verifies the composite signature against the TSI public key from its own verified spec.
     Trust in the mailbox is not needed.
  3. It requires `version >` the last applied version for that secret, persisted in sled as a number.
  4. It opens the envelope with its provider key.
  5. It writes the new value to the workload's secret mount, as a temporary file, `fsync`, then an
     atomic `rename`. The running container sees the new file without a restart.
  6. It persists the applied version and nothing else.
- **Failure is fail-to-previous.** Any refusal at steps 1–4 leaves the last applied value in place
  and records only an error code (no value, no name), so the workload keeps running with its last
  good secret.
- **Rotation is not a restart.** Rotatable secrets are read-only files in a per-workload tmpfs bind
  mount. Environment variables are not used for rotatable secrets, because a container cannot
  re-read its environment (Open questions).
- **No chain acknowledgement.** An applied update is not recorded on chain and needs no new
  extrinsic. This ADR adds no chain write for rotation.

### 5. Erasure

- **Agent:** secret values live only in the tmpfs mount and in buffers that are zeroed when the
  lease ends. They never go to sled, to logs or to a file on the disk. The stop path removes the mount.
- **Mailbox:** the envelope and every pending update are deleted at lease end, as ADR-045 §4 already
  requires. The design does not rely on this, as ADR-045 §6 says.
- **Provider key rotation** makes every envelope sealed to the old seed unreadable (ADR-045 §6).
- **Tenant:** rotating TSR and rewrapping the DEKs, then destroying the old TSR, erases the tenant's
  history. Destroying a DEK erases that version.

### 6. Threshold sharing (optional, deferred)

Threshold sharing is **not** part of the default path. Two variants differ in feasibility:

- **Shares among the tenant's own devices (k-of-n).** This is an off-chain split of TSR. It needs
  no mesh. It can be considered as a tenant-side feature after Stage 1.
- **Shares held by providers.** Reconstruction would need several providers online together to
  cooperate. That needs peer transport, which is ADR-020's mesh gate. So provider-held shares wait
  for ADR-020.

### 7. Staged rollout and rollback (ADR-012 §7)

| Stage | Scope | Gate | Rollback |
|---|---|---|---|
| 0 | This ADR, accepted. No code. | Owner acceptance | n/a |
| 1 | Tenant tooling: TSR generation, DEK wrapping, secret section of `WorkloadSpec`, deploy-time secrets only. No rotation. | ADR-045 implementation (#229) complete. ADR-050 stage 0 already in code. | Disable the secret section. Deploy-without-secrets keeps working. |
| 2 | Signed SecretUpdate with live rotation (§4). | **ADR-050 stage 1 first.** The TSI is composite, so the mailbox needs `crypto/mldsa` (Go ≥ 1.27), and the Agent needs aws-lc-rs ML-DSA. An Ed25519-only TSI must not ship. | Stop accepting updates. Running workloads keep their last applied version. No data is deleted. |
| 3 | Volume keys (#59) and backup keys (#58). | A storage ADR under ADR-012 §6, not this one. | Disable new volume keys. Existing unencrypted volumes keep working. |
| 4 | Threshold sharing among providers. | ADR-020 | Disable. Single-holder TSR remains. |

Each stage keeps its predecessor operable for one release. A stage that cannot roll back has not met
its exit criteria (ADR-012 §7).

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Provider reads a secret it runs with | Secret disclosed to the provider | **Inherent.** The provider runs the workload. Mitigations are scoping, rotation and short leases. Confidentiality from the provider needs TEEs (ADR-022, #60). Stated, not solved. |
| Control Plane reads a secret | Secret disclosed by the operator | Custodial path refuses secret material (§3). The Control Plane never holds a secret key. |
| Chain observer reads the commitment | Guessing the spec | Salted `spec_hash` (ADR-045 §2, 32-byte salt). Only the commitment is on chain. |
| Mailbox reads an update | Secret disclosed | HPKE X-Wing to the provider. The mailbox sees `lease_id`, `version`, `not_after_block`, the size, and the timing. |
| Mailbox or third party alters or replays an update | Wrong secret, or an old secret | Composite TSI signature, HPKE info binding lease, secret and version, and the monotonic version check at the Agent (§4). |
| Replay of an older version | Rollback to a revoked secret | `version` strictly increasing and persisted (§4 step 3). |
| Expired update delivered late | Secret applied after the tenant revoked it | `not_after_block` checked against the finalized head (§4 step 1). |
| Third party pushes an update to a lease it does not own | Secret injected | Signature must verify against the TSI committed in the spec, not against any account the mailbox chooses. |
| Stolen TSI or TSR | Attacker rotates or reads the tenant's secrets | Non-custodial by design (ADR-012 §4). Rotate TSR, rewrap, destroy the old key. Stated residual. |
| Logs or error messages leak a value | Secret disclosed | Only error codes are logged. A canary test enforces it (Tests 2). |
| Agent disk or sled read after a lease | Secret disclosed | Values only in tmpfs. sled holds versions and commitments only. |
| Provider keeps a plaintext copy after lease end | Secret disclosed | Zeroing and mount removal at stop (§5). Cannot be proved from outside; stated residual. |
| Store-now-decrypt-later on ciphertext | Future disclosure | X-Wing for every sealed value (ADR-050 §2). Signatures are composite (ADR-050 §1). |
| Size and timing of updates | Traffic leaks the secret's shape | Padding is an open question. Stated residual. |
| Tenant under-declares secret count or size | Provider over-commits | Limits checked against the committed spec (ADR-044 check 3), and the mailbox size bound (256 KiB). |
| Denial of rotation by withholding | Old secret stays live | The Agent keeps the last good value (§4). Withholding is the mailbox's only power, and a second locator covers it (ADR-045 §4). |

## Tests required

A future implementation must pass all of these before it ships.

1. **Commitment only on chain.** After a workload with secrets is scheduled and deployed, the chain
   storage and events contain only the salted `spec_hash`. A canary value is searched for in chain state
   and events and must not appear.
2. **No value in logs.** Seed canary secret values through deploy, update, refusal and crash paths. Search
   the Agent and Control Plane logs, error strings and panic output. The canary must not appear.
3. **Info binding.** An update sealed for one `lease_id`, secret or `version` fails to open under another.
   An update sealed under another genesis fails too.
4. **Replay and rollback.** A repeated `version`, and a lower `version`, are refused, including after an
   Agent restart. The persisted value is what the check reads.
5. **Deadline.** An update whose `not_after_block` is below the finalized head is refused.
6. **Signature.** A missing signature is refused. An Ed25519-only signature is refused where a composite is
   required. The ADR-050 composite tests apply: stripping one component fails, and a component replayed
   alone fails.
7. **Live rotation without restart.** A running container reads the new value within a bounded time. Its
   container id and start time are unchanged.
8. **Failure keeps the last good value.** Each refusal in §4 leaves the previous value in place, and the
   workload keeps running.
9. **Control Plane down.** The full flow (K2 submit with secrets, K4 deploy, K5 rotate and stop) passes
   with no Control Plane or Portal process. It lives in a new suite under `tests/e2e/suites/`, reporting
   K2, K4 and K5 separately (ADR-043 §2).
10. **Custodial refusal.** A v1 submission carrying secret material is refused, and nothing is stored.
11. **Erasure.** After stop, the mount is gone and no value is in sled. Old envelopes stop opening after
    provider key rotation (ADR-045 test 9).
12. **Stored encryption.** Hybrid X-Wing wrapping round-trips. It fails if either the X25519 or the ML-KEM
    share is tampered (ADR-050 test 3). It must not be the X25519-only `eventlog.EncryptPayload`.
13. **Cross-language vectors.** Go and Rust produce and verify the same update digest, envelope info and
    composite signature on fixed vectors.
14. **Ciphertext only at storage nodes (Stage 3).** A storage node given a volume or backup stores only
    ciphertext. Written as a test once the storage ADR lands.
15. **No NIST curve.** The existing `control-plane/internal/pki/adr048_test.go` checks extend to every new
    package.

## Out of scope

- **Any new database, secret store, KMS, vault-compatible API, HSM or key server.** Each needs its own
  ADR under ADR-012 §6 before it is introduced. This ADR introduces none.
- **Threshold sharing among providers.** Gated by ADR-020 (§6).
- **Volume and backup encryption storage** (#58, #59). The storage layer needs the ADR-012 §6 follow-up
  to ADR-021. This ADR gives only the key interface.
- **Composite signatures on chain accounts** (ADR-050 stage 2) and GRANDPA or smoldot (ADR-050 stage 3).
- **Fees and deposits** for update traffic (ADR-046).
- **Key escrow or recovery.** Forbidden (ADR-012 §4, ADR-043 §8).
- **Portal custody of tenant keys** (ADR-043 open question 4).
- **Confidentiality from the provider** (ADR-022, #60).
- **Environment-variable rotation.** Not supported (§4).
- **Amending ADR-045's text** (the X25519 wording at its line 139, which the code no longer matches). That
  is a separate change.
- **Reusing or repairing `control-plane/internal/eventlog/encryption.go`.** Its X25519-only design is not
  taken forward. Its fate is a follow-up change.

## Consequences

- Secrets get one defined path, and that path needs no Control Plane.
- `protocol/proto` gains the secret section of `WorkloadSpec`, and a SecretUpdate message for the mailbox
  and the Agent. Both are additive, and both need consumer analysis and `buf breaking` checks (AGENTS.md).
- The Agent gains a secret mount and the update verifier. The mailbox gains the update PUT and the
  composite verifier, which needs the Go ≥ 1.27 toolchain (ADR-050 stage 1).
- The tenant client gains TSR, TSI and DEK handling. Tenant keys are created and kept on the tenant's side
  only, so key loss is data loss (ADR-012 §4).
- The X25519-only `eventlog.EncryptPayload` must not be used for secret material. Its fate is a follow-up.
- Rotation becomes a second, separate path beside deploy-time delivery. Stage 2 is the largest risk, and
  it waits on ADR-050 stage 1.
- No new on-chain state, no new extrinsic, and no new Control Plane authority.

## Decisions (accepted 2026-12-18)

- Q1 (rotation UX): file-mounted live rotation only, no environment variables with restart. Reason: it is the only form that meets the no-restart criterion.
- Q2 (limits): 16 secrets per lease, 64 KiB each, inside the 256 KiB envelope bound. Reason: bounded and simple to test.
- Q5 (tenant root backup): keep both a seed file and a recovery phrase, with no escrow. Loss of the root means loss of the secrets history. Reason: no third party may hold the key.
- Q6 (Portal custody): no Portal holds the tenant secrets root in v1. Reason: a Portal holding it would be an authority that ADR-043 forbids.
- Q12 (ADR-045 wording): align ADR-045 §3 to the X-Wing code in a separate amendment, which this ADR does not make. Reason: the code is the fact, and the text is stale.
- Provider plaintext visibility (not a numbered question): the provider can see the plaintext of secrets during the lease until Stage 4 TEE work (ADR-022, #60). Accepted, and to be stated in user-facing documentation. Reason: no current design can prevent it.

## Open questions for the accepting reviewer

Product and economic choices. The design above is a recommendation for each.

3. **Who pays for update traffic and mailbox storage**, and whether updates carry a deposit (ADR-046).
4. **Padding.** Pad envelopes to fixed size buckets to hide secret size, at the cost of bandwidth?
7. **Threshold.** Wanted at all? If so, k-of-n across the tenant's own devices first, and provider shares
   only after ADR-020.
8. **Retention after stop.** How long may a provider keep plaintext after lease end? Recommended: zero at stop.
9. **Acknowledgement.** Must the tenant learn the applied version? This ADR adds no chain ack. Is an
   off-chain status read through the Agent enough?
10. **Ordering.** Stage 2 waits for ADR-050 stage 1. Recommended. The alternative, an Ed25519-only TSI as a
    temporary measure, is rejected here.
11. **Volume keys.** Accept that the provider sees a volume key for the life of the lease, as it does a
    secret? Or require a volume key that only the tenant holds, which would need a different storage design?

## Verification

This ADR was written by reading source. No build or test was run, because the change is documentation only.

Read in full: `AGENTS.md`; `docs/adr/012` (§3, §4, §6, §7); `docs/adr/043` (§2, §5, §6, §8); `docs/adr/045`
(§1–§7, Amendment 1); `docs/adr/050` (full); `docs/adr/049` (§4); `docs/adr/046` (header, for style). Read in
part: `docs/adr/048` (for the X25519 and HPKE allow-list). Issue #344 read via `gh api`.

Checked against source, with the lines recorded above:
`protocol/proto/openinfra/shared/v1/shared.proto:107-113`;
`protocol/proto/openinfra/agent/v1/agent.proto:82,135,160`;
`control-plane/migrations/000004_workloads.sql:5`;
`control-plane/internal/workloadapi/postgres.go:114-117`;
`provider-agent/crates/agent-chain/src/hybridkem.rs:1-16,69,89,254-259`;
`control-plane/internal/hybridkem/hybridkem.go:4-6,303,334`;
`control-plane/internal/hybridkem/envelope_info.go:24`;
`control-plane/go.mod:3`;
`provider-agent/crates/agent-chain/src/encryption.rs:33-38,111`;
`blockchain/pallets/provider-registry/src/lib.rs:218-220,370,711-715`;
`control-plane/cmd/mailbox/main.go:1-31`;
`control-plane/internal/mailbox/mailbox.go:105-106,196-200`;
`control-plane/internal/envelopesig/envelopesig.go:27,81,100,115`;
`provider-agent/crates/agent-core/src/identity.rs:52-63`;
`control-plane/cmd/tenantctl/main.go:86`;
`provider-agent/crates/agent-core/src/local_state.rs:317`;
`provider-agent/crates/agent-api/src/specdelivery.rs:123-133`;
`control-plane/internal/eventlog/encryption.go:29-38,62-71`.

Not verified, and stated as such:
- The composite ML-DSA construction and byte layout (ADR-050 leaves them to the implementing PR).
- Whether any Go or Rust release ships `crypto/mldsa` before Go 1.27. ADR-050 says it is unconfirmed.
- The Agent's erasure of plaintext after a lease. The design says what must happen. The current code
  was not traced to confirm that it happens.
- Issues #58, #59 and #229 were not read. Their scope is taken from this ADR's references only.
- The ADR-045 line cited by ADR-050 (`045:128`) has moved to line 139 in this tree. This ADR cites the
  current line.

## Stage 2 implementation note: the consumer signature on a PUT

ADR-051 §4 fixes the TSI signature and the envelope, but not the mailbox PUT's own authentication. The implementation fixes it as follows (`control-plane/internal/secretupdate/consumer.go`):

```
digest = sha256("openinfra-secret-update-consumer-v1\0" || genesis || lease_id || secret_id || version || not_after_block || sha256(envelope) || sha256(tsi_signature))
```

The lease consumer signs this digest with the ADR-045 Amendment 1 wallet scheme. It covers the TSI signature, so a valid PUT cannot be resent with another TSI signature and displace the tenant's update. The mailbox checks it; the Agent does not need it. The digest names no mailbox, so one signed update can be posted to several mailboxes (see the handler's doc comment in `control-plane/internal/mailbox/secretupdates_http.go`).

## Amendment 1 (Proposed): an encrypted copy of secrets on the provider's disk

**Status: Proposed.** Not in force. It changes section 5 (Erasure), which the repository owner accepted on 2026-12-18. It needs the owner's decision before any code that writes a secret to disk is merged. Security reads it first.

### Why

Section 5 says that the Agent's secret values "live only in the tmpfs mount ... never go to sled, to logs or to a file on the disk". A host reboot empties tmpfs. Today a container with secrets does not come back after a reboot: its restart starts the old container, whose secret directory is gone, and Docker refuses to start it. Nothing re-delivers the secrets: the mailbox deletes an envelope at lease confirmation, holds envelopes in memory only, and a provider key rotation makes old envelopes unreadable (ADR-045 sections 4 and 6). So after a reboot the workload cannot run with its secrets.

### Who chooses, and off by default

- The tenant chooses per workload, in the signed spec. The default is off: a workload without the choice keeps section 5 exactly as written, so the promise stays true for everyone who does not ask.
- Managed databases (ADR-058, field 19) use the same choice, in their block, and the same rules.

### What the disk means

Whoever takes the provider's disk, or a copy of it, can read the secrets, because the key is on the same disk. The encryption mainly makes erasing easier: destroying the key and the copy erases the values. It does not protect them from someone who has the whole disk.

### The rules

1. **RB1, binding.** The copy is bound to the workload id, the lease, the chain's genesis and the hash of the signed spec. It is checked at restore; a copy under another binding is refused.
2. **RB2, erasure.** Copy and key are erased before a clean stop is confirmed, and at the lease's end. A stopped workload that is not yet at the end of its lease keeps them, so it can start again.
3. **RB3, rotation.** A rotation rewrites the copy first, then the tmpfs. A reboot in between finds the new copy.
4. **RB4, restore.** A restore happens only once the finalized lease is seen active on the chain.
5. **RB5, backups.** The key folder stays out of backups and snapshots. Backups and snapshots copy volumes only.

Rules 1 to 5 apply to both cases.

### The two cases

- **Ordinary workloads** (sealed spec with `secrets`): an encrypted copy, one per workload, written at deploy and restored into tmpfs at start, when the tenant has chosen it.
- **Managed databases** (ADR-058, field 19): the same mechanism. Specified in DP16 section 6 and implemented in the draft PR claude/db-dp16-copy.

### What stays the same

- The values are never in logs, in sled, or in a state record.
- The mailbox still deletes envelopes at lease confirmation.
- Rotation (section 4) still writes to tmpfs. A workload that chose a copy gets it rewritten first, under RB3.

### Alternative rejected: no copy, re-fetch the spec after a reboot

It needs the mailbox to keep the envelope after confirmation, which breaks ADR-045 section 4, and it still fails after a provider key rotation. Rejected for now.

### Decision needed

Whether a tenant may choose, per workload, an encrypted copy of its secrets on the provider's disk, under rules RB1 to RB5 and with the disk statement above, so that a container survives a host reboot. If the answer is no, the ordinary restart says "secrets not on this host; redeploy", and the database start loop waits.
