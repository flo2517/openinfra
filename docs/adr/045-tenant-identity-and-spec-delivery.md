# ADR-045: Tenant on-chain identity and workload-spec delivery

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« OK for ADR-045 »* —
after reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted
as written, which settles Open questions 1, 2 and 4 in its direction: mailboxes are the first
delivery channel (§4); providers publish a dedicated X25519 encryption key (§3); `delivery` holds at
most two locators of 128 bytes (§4). Open question 3 (whether the custodial Control Plane path stays
indefinitely) remains open: this ADR keeps it for the transition and does not decide its end.
Nothing here is implemented by this document; issue #229 carries the implementation.

**Amendment 1 (Accepted, 2026-12-09).** The mailbox-squatting gap in §4's `PutEnvelope`
contract — first-write-wins from anyone, over an unauthenticated HPKE base
mode — found in the #297 review (#300 item 1), is closed by Amendment 1
below. The repository owner accepted it explicitly, in-session on
2026-12-09: *« Oui, j'accepte »* (PR #301, owner decision). Its effects
fold into §4's PutEnvelope contract (consumer-signed only); the
implementation (mailbox verification and `tenantctl` signing) is the next
code PR, tracked in #300 item 1 — no code ships with this amendment, per
issue #300's own rule (« à rédiger en Proposed et à faire accepter par le
propriétaire »).

This is the ADR that ADR-043 §5 names as the Stage 1 gate **"Tenant on-chain identity and
workload-spec delivery"**. It lifts no `AGENTS.md` prohibition; it adds a mechanism.

**Numbering note.** `045` follows ADR-044 (PR #232) in submission order. This branch is stacked on
#232's branch because it builds on ADR-044's Agent chain access; merge order is #227, #232, then
this PR.

## Context

### The gap this closes

ADR-043's kill test needs a tenant to submit a workload (row K2), have it delivered to the chosen
provider (K4), and stop it (K5) with no Control Plane running. Three facts make that impossible
today:

1. **Every lease's consumer is the bridge account.** ADR-029's Context established it from source:
   *"every `pallet-lease::create_lease` call today is signed by the bridge account as `consumer`"*,
   with `registrar.go`'s own check (*"lease %d is not owned by the bridge account"*). ADR-012 §1:
   the tenant *"has no on-chain identity today."* The tenant exists only as a Control Plane user row
   (`control-plane/migrations/000009_users_and_api_keys.sql:31`: `workloads.owner_id uuid REFERENCES
   users(user_id)`).
2. **The chain commits to only part of the spec.** A lease's `resource_hash` is
   `sha256("openinfra-resource-v1\0" || definition || 0x00 || image)` (`worker.go:807-816`).
   `DeployRequest` also carries `runtime`, `vm`, `volumes` and `security_context`
   (`agent.proto:82-97`), which no on-chain value covers. ADR-044 §3 names this as Phase A's residual
   and hands it to this ADR.
3. **Only the Control Plane can deliver the spec.** The Agent's only inbound channel is the Control
   Plane's mTLS gRPC push (ADR-027). The provider registry publishes no address for an Agent:
   `Provider { owner, public_key, status }` (`blockchain/pallets/provider-registry/src/lib.rs:215-219`).

### What already exists

- **Tenants already hold chain-compatible keys.** ADR-014's wallet login accepts Ed25519 and Sr25519
  signatures, and `wallet_accounts` maps a wallet account to a Control Plane user
  (`control-plane/migrations/000011_wallet_login.sql:1,20`). The runtime's extrinsic
  format is `frame::runtime::types_common::BlockOf` (`blockchain/runtime/src/lib.rs:770`), whose
  signature type is `MultiSignature` over `AccountId32`, so those same Ed25519 and Sr25519 keys can
  sign extrinsics.
- **The runtime already records whoever signs as the consumer.** `create_lease` is `ensure_signed`
  and stores the signer as `consumer` (`blockchain/pallets/lease/src/lib.rs:120-127`), and
  `schedule_workload` passes its signer to `LeaseCreator::create_lease` as `consumer` (slice 1b,
  `blockchain/pallets/scheduling/src/lib.rs:529-537,613-619`). A tenant that signs its own request
  becomes the lease's consumer with no runtime change.
- **Escrow already expects a tenant signature.** ADR-029 §3–§4 reserves funds from a signed `payer`
  account, deliberately decoupled from the bridge-held `consumer`.
- **The Agent can read the chain** (ADR-044, Accepted): finalized `Leases` and `ScheduledLeases`
  reads, and the restart rule that stops containers whose lease reaches a terminal state (§6).

## Decision

### 1. Tenant identity: the lease's `consumer` is the tenant's own account

A tenant is an on-chain `AccountId` controlled by the tenant's wallet (Ed25519 or Sr25519). It
becomes the identity of a workload by **signing the scheduling request itself**:

- `schedule_workload` signed by the tenant makes the tenant the lease's `consumer` (no runtime change,
  per the Context).
- The same account is the natural escrow `payer` (ADR-029), and is the only account that may stop the
  workload (§5).
- **No personal data is attached.** The account is a public key, nothing more: no name, no email, no
  registration record (ADR-012 §3 one-way rule). Accounts are linkable across the leases they sign;
  tenants who care use one account per project. This linkability is stated, not solved.
- A Portal (ADR-043) may map its users to wallet accounts, as `wallet_accounts` already does, but it
  never signs for them.

**The custodial path stays during transition.** A workload submitted through the Control Plane's
existing API keeps today's behaviour: the bridge signs and is the consumer. This is ADR-043's opt-in
custodial mode (its open question 4), kept as the transition path and clearly labelled as custodial
in the Portal's API. It is not removed by this ADR.

### 2. Full-spec commitment: `openinfra-spec-v2`

A new protobuf message, `WorkloadSpec` (in `shared.proto`), carries everything the Agent needs to run
the workload: the `WorkloadDefinition`, the image, `runtime`, `vm`, `volumes`, `security_context`,
a reserved field for environment and secret material (none exists today), and a **32-byte random
salt**.

The commitment is:

```
spec_hash = sha256("openinfra-spec-v2\0" || spec_bytes)
```

where `spec_bytes` is the exact encoded `WorkloadSpec` the tenant produced. As with v1, the exact
bytes are what is committed, so no canonical encoding is needed: whoever verifies hashes the bytes it
received.

- **The tenant passes `spec_hash` as `schedule_workload`'s `workload_id_hash`.** It flows unchanged
  into the lease's `resource_hash`, so no new storage field is needed and ADR-038's idempotency key
  keeps working (a retry with the same bytes is the same request).
- **The salt makes the commitment hiding.** Without it, a low-entropy spec (a well-known image with
  default settings) could be guessed by hashing candidates. With it, the on-chain hash reveals
  nothing about the spec.
- **The domain prefix tells the two versions apart.** v1 (`openinfra-resource-v1`) stays for the
  custodial path; v2 for tenant-signed requests. The envelope (§3) declares its version, and the
  Agent applies the matching formula. A v1 hash can never verify as v2, or the reverse.
- **The runtime cannot check the spec against the declared requirements**, because it never sees the
  spec. The Agent does: ADR-044 §3 check 3 refuses a spec whose requirements exceed the committed
  capacity. A tenant who under-declares to the chain loses its lease, never the provider's capacity.

With v2, every field the Agent acts on is covered by the on-chain commitment. **ADR-044 §3's residual
is closed** for tenant-signed workloads.

### 3. Confidentiality: the spec is encrypted to the chosen provider, after scheduling

The tenant cannot encrypt to a provider before the chain has chosen one. The flow is therefore:

1. The tenant builds `spec_bytes`, computes `spec_hash`, and signs `schedule_workload(spec_hash, …,
   delivery)` (§4 for `delivery`).
2. The chain chooses provider P and the lease finalizes.
3. The tenant's client reads P's **encryption key** from the chain and encrypts `spec_bytes` to it:
   the **spec envelope**.
4. The envelope is delivered (§4); the Agent decrypts it, recomputes `spec_hash`, compares it with
   the finalized lease's `resource_hash`, and runs the ADR-044 checks.

**Encryption.** HPKE (RFC 9180), base mode, X25519 + HKDF-SHA256 + ChaCha20-Poly1305. The HPKE `info`
binds the envelope to its context: `"openinfra-spec-envelope-v2\0" || genesis_hash || lease_id`. An
envelope encrypted for one lease therefore cannot be replayed into another lease or another chain.

**A dedicated provider encryption key.** The provider publishes an X25519 public key on-chain through
a new provider-signed call in `pallet-provider-registry` (`set_encryption_key`), stored next to
`public_key`. It is separate from the Ed25519 identity key, so signing and encryption keys can be
rotated independently. A provider without an encryption key is **not eligible** for tenant-signed
(v2) workloads; the custodial v1 path is unaffected.

**The tenant must stay online until delivery.** Steps 3 and 4 happen after scheduling. If the tenant
never delivers, ADR-038's `DeploymentTimeout` and permissionless `abandon_unstarted_lease` release
the capacity. Delegating steps 3–4 to a Portal means giving it the plaintext spec: that is custodial
by definition, allowed only as an explicit opt-in, and outside this ADR's non-custodial path.

### 4. Delivery: untrusted mailboxes first

Because the envelope is encrypted to P and verified against an on-chain hash, **the channel that
carries it needs no trust**: it can read nothing and alter nothing undetected. Its only power is to
withhold, which the timeout already covers.

**Chosen first channel: mailboxes.** A mailbox is a small service, a Portal function that anyone may
run, including the tenant itself, with two operations:

- `PutEnvelope(lease_id, envelope)`: accepted only for a lease that exists in finalized state, has
  not been confirmed, and has no envelope yet; bounded size (proposed 256 KiB).
- `GetEnvelope(lease_id)`: returns the envelope.

A mailbox deletes the envelope when the lease is confirmed or reaches a terminal state.

**How the Agent knows where to look.** `schedule_workload` gains a bounded `delivery` argument: up to
two mailbox locators of up to 128 bytes each, stored per lease in `pallet-scheduling` and removed
when the lease ends. A locator names a public service endpoint, never a person or a home address,
which keeps it inside ADR-012 §3's one-way rule. The Agent polls the lease's locators (ADR-044
Phase B) and may also poll mailboxes its operator configures.

**Why not direct tenant-to-Agent first** (ADR-043 open question 5): it requires each Agent to publish
a reachable address. Putting provider IP addresses on-chain would make potentially personal,
permanent data public, which the one-way rule forbids. Direct delivery arrives with ADR-020's mesh
and DHT discovery, where reachability does not need a permanent on-chain record. **Content-addressed
storage** (Stage 3) plugs in later as one more locator type; nothing in this design changes.

**The push path carries the same envelope.** During transition, `DeployRequest` gains a
`spec_envelope` field. A Control Plane relaying a tenant-signed workload passes the envelope it
received, opaque, and the Agent verifies it exactly as in pull mode. The Control Plane never sees the
plaintext of a tenant-signed workload.

### 5. The tenant stops its own workload

`pallet-lease` gains a consumer-signed call (`request_completion(lease_id)`): `ensure_signed`, the
caller must be the lease's `consumer`, and it moves an `Active` lease to `Completed`. The Agent
already reads `Leases` state under ADR-044 and stops containers whose lease is terminal (ADR-044 §6),
so the stop reaches the provider with no Control Plane involved. The root-gated `update_lease_state`
remains for the custodial path.

### 6. Erasure and retention

ADR-012 §4 requires tenant-private data to be erasable.

- **On-chain:** only the salted `spec_hash` and up to two mailbox locators, both public by design and
  containing no tenant data. Locators are removed when the lease ends.
- **Mailboxes:** delete the envelope when the lease is confirmed or ends. This cannot be proved, so
  the design does not rely on it:
- **Key rotation is the erasure mechanism.** Every envelope is encrypted to the provider's current
  encryption key. When the provider rotates that key and destroys the old private key, every envelope
  still held anywhere becomes unreadable.
- **The Agent** keeps the plaintext spec only for the lease's lifetime and deletes it with the
  workload, keeping only what ADR-028's local state needs (lease, container, phase).

### 7. Transition and rollback (ADR-012 §7)

- **Additive only.** v1 hashing, custodial submission, root-gated lease transitions and the push path
  all keep working. Tenant-signed v2 workloads are a second path, not a replacement.
- **Agents** accept v2 envelopes in ADR-044's `verify` and `pull` modes; in `off` mode they ignore
  them and behave as today.
- **Rollback** stops accepting new v2 submissions at the Portal. Leases already scheduled under v2
  finish normally, because the Agent verifies them on its own.
- **Public networks**: tenant-signed submission must not open on a public network before #230
  decides fees, since every tenant becomes a signer.

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Mailbox or Control Plane alters the envelope | Wrong spec | Decryption fails, or the hash no longer matches `resource_hash`: refused |
| Mailbox withholds the envelope | Workload never starts | Second locator; operator-configured mailboxes; `DeploymentTimeout` releases capacity |
| Mailbox reads the envelope | Spec leak | Encrypted to the provider's key (HPKE); the mailbox sees ciphertext and size only |
| Envelope replayed to another lease or chain | Wrong workload on another lease | HPKE `info` binds `genesis_hash` and `lease_id` |
| Guessing the spec from the on-chain hash | Spec leak | 32-byte salt in `WorkloadSpec` |
| Tenant under-declares requirements to the chain | Provider over-commits | Agent refuses a spec above committed capacity (ADR-044 check 3) |
| Mailbox spam | Mailbox storage exhausted | Envelopes accepted only for finalized, unconfirmed leases without an envelope; size bound; deleted at lease end |
| Linking a tenant's leases | Privacy loss | Stated residual; one account per project recommended; no personal data on-chain |
| Provider reads the spec | Expected: it runs the workload | Unchanged; closed only by Stage 4 TEEs |
| Stolen tenant key | Attacker submits or stops the tenant's workloads | Non-custodial by design (ADR-012 §4: no recovery backdoor); key rotation per ADR-041 |

## Tests required

1. **Identity**: a `schedule_workload` signed by a tenant wallet (Sr25519 and Ed25519) records that
   account as `consumer`; the bridge path still records the bridge.
2. **Commitment**: v2 hash vectors shared between Go, Rust and the tenant client; v1 and v2 never
   cross-verify; a spec changed by one byte (including the salt) is refused.
3. **Encryption**: an envelope opens only with the chosen provider's key; with another lease's
   `lease_id` or another chain's genesis hash in `info` it fails; a provider without an encryption key
   is not selected for v2 workloads.
4. **Mailbox**: `PutEnvelope` refused for an unknown, unfinalized, confirmed or already-filled lease and
   above the size bound; envelope deleted at confirmation and at lease end.
5. **End to end, no Control Plane running**: a tenant submits, the lease finalizes, the tenant posts
   the envelope, the Agent (ADR-044 pull) deploys, confirms, and stops after `request_completion`.
   This is ADR-043 kill-test rows K2, K4 and K5.
6. **Push transition**: a Control Plane relaying a v2 envelope cannot read it; a tampered relayed
   envelope is refused.
7. **Timeout**: an envelope never delivered leads to abandonment and released capacity.
8. **Stop authority**: `request_completion` by anyone other than the consumer is rejected.
9. **Erasure**: after encryption-key rotation, an old envelope no longer opens with the Agent's key
   material.

## Out of scope

- Fees and who pays for tenant extrinsics (#230).
- Direct tenant-to-Agent delivery and provider reachability (ADR-020).
- Content-addressed storage as a locator type (Stage 3, ADR-021's follow-up).
- Custodial Portals beyond the existing Control Plane path (ADR-043 open question 4).
- Tenant key recovery: none, by design (ADR-012 §4).
- Changing escrow (ADR-029); it already takes a tenant-signed payer.

## Consequences

- `protocol/proto` gains `WorkloadSpec` and `SpecEnvelope`, and `DeployRequest` gains `spec_envelope`
  (additive; consumer analysis and `buf breaking` per `AGENTS.md`).
- `pallet-scheduling` gains the bounded `delivery` locators; `pallet-lease` gains the consumer-signed
  `request_completion`; `pallet-provider-registry` gains `set_encryption_key`, and v2 eligibility
  requires it.
- A **mailbox** becomes the second Portal function defined by an ADR, after the dashboard.
- The Agent gains HPKE decryption and v2 verification inside ADR-044's checks.
- ADR-044 §3's residual (`runtime`, `vm`, `volumes`, `security_context`) is closed for tenant-signed
  workloads; custodial v1 workloads keep it until the Control Plane path is retired.
- ADR-043 open question 5 gets this ADR's answer (mailboxes first) if accepted.

## Open questions for the accepting reviewer

1. **Mailboxes first** (§4) rather than direct delivery or content-addressed storage first?
2. **A dedicated X25519 encryption key** (§3) rather than deriving one from the Ed25519 identity key?
   A dedicated key costs one new call and storage field, and allows independent rotation.
3. **Should the custodial Control Plane path stay indefinitely** as an opt-in, or be removed once the
   kill test passes?
4. **Are two locators of 128 bytes** the right bound for `delivery`?

## Amendment 1 — consumer-signed PutEnvelope (Accepted, 2026-12-09)

*Accepted by the repository owner explicitly, in-session on 2026-12-09:
« Oui, j'accepte » (PR #301) — recorded in the Status section above, in the
ADR-047 Amendment 1 format. The consumer-signed PutEnvelope implementation
is the next code PR, tracked in #300 item 1; no code ships with this
amendment.*

### The gap

§4's `PutEnvelope` is first-write-wins from anyone: a mailbox accepts an
envelope for any finalized, unconfirmed, unfilled lease from whoever asks.
And §3's HPKE is base mode — unauthenticated: anyone who knows the
provider's published encryption key and the public `info` can seal a
valid-looking envelope to P over ANY spec bytes. The two facts compose
into **mailbox squatting at the source**: a squatter races the tenant's
PUT to each mailbox the tenant names, plants a mismatching envelope, and
the Agent — which since #297 correctly tries every locator — finds a
`SPEC HASH MISMATCH` at every candidate and deploys nothing. The lease
times out and is abandoned (`DeploymentTimeout` → fail-closed
abandonment), so the squat costs the tenant the workload's start and
nothing else — but it is a free, permissionless denial of service against
every v2 lease.

The tenant's locators are no shelter: the `delivery` argument is public
on-chain, so the squatter knows exactly which mailboxes to squat, and can
take every one. The Agent's candidate loop is exactly where the fix must
NOT be — a veto there re-introduces the denial of service #297 removed.
The squat is at the mailbox's accept rule, so the fix belongs at the
mailbox's accept rule.

### The rule

`PutEnvelope` carries a **signature by the finalized lease's `consumer`**,
and the mailbox verifies it BEFORE accepting:

| Piece | Value |
|---|---|
| The signed message | `sha256("openinfra-envelope-signature-v1\0" \|\| genesis_hash \|\| lease_id \|\| sha256(envelope))` — a domain prefix (the practice of §2's `openinfra-spec-v2` and §3's envelope `info`), the chain's genesis (no cross-chain replay), the lease id as a little-endian u64 (no cross-lease replay), and the envelope's hash (any tampering with the stored bytes invalidates the signature; signing the hash, not the envelope, keeps the signed message bounded whatever the envelope's size) |
| The signer | the finalized lease's `consumer` account — the tenant's own on-chain identity (ADR-045 §1): the same Ed25519 or Sr25519 key that signed `schedule_workload`. No new key, no registration, no storage: the account's 32 bytes ARE the public key for both schemes, and the chain already records the consumer (`create_lease`'s `ensure_signed`; `schedule_workload` passes its signer) |
| The signature | the runtime's `MultiSignature` shape (scheme tag + 64 bytes), so the mailbox verifies with exactly the chain's own signature semantics — no new crypto, and ADR-048 holds (Ed25519/Sr25519 only; no NIST curves). Both schemes are the ones ADR-014's wallet login already accepts |
| The verifier | the mailbox, at its own verified finalized head — a read it ALREADY performs: acceptance needs the lease (exists, finalized, unconfirmed, unfilled), and the `Leases` value's fixed layout carries the `consumer` at bytes 32..64. The check adds no new chain read, and inherits the mailbox's fail-closed Put posture (an unverifiable lease is a refused PUT) |

The mailbox's accept rule becomes: the lease exists in finalized state,
has not been confirmed, has no envelope yet, is within the size bound —
**AND the PUT's signature verifies against the lease's `consumer` over
the message above**. First-write-wins from anyone becomes
**consumer-signed only**.

The custodial path is unaffected by construction: its consumer is the
bridge account, its delivery is the push path (§4's "the push path
carries the same envelope"), and the bridge never names mailboxes. If a
custodial lease ever did use a mailbox, the rule is uniform — the
consumer (the bridge) signs.

### What this buys, and what it does not

- **The squatting source dies.** A third party can no longer plant an
  envelope at any mailbox: without the consumer's signature the PUT is
  refused. The Agent's no-veto candidate loop stays exactly as #297
  merged it — a mismatching envelope can now only come from the consumer
  itself or from a corrupt/buggy mailbox, both already handled
  per-candidate.
- **Nothing on-chain changes.** The signature is verified off-chain by
  the mailbox; the chain never sees it. No new call, no new storage, no
  fee surface (ADR-046 untouched), no runtime change, no
  `protocol/proto` change (the mailbox protocol is HTTP, not proto).
- **The tenant signs once, delivers many.** The same signature rides the
  same envelope to every locator: the message binds genesis + lease_id +
  envelope hash, so it cannot be re-used for another lease or chain — but
  re-PUTting it to a second mailbox is the design's point (one signing,
  many locators).
- **A captured envelope re-PUT is harmless.** `GetEnvelope` is public, so
  a third party can copy the consumer's signed envelope from one mailbox
  and PUT it to another first. That is harmless — it is the correct
  envelope, verified by the same signature and hash, and it helps
  delivery (test 6 covers the same-signed re-PUT by design).
- **Residual: the consumer can squat its OWN lease** (self-DoS: plant a
  mismatch at its own mailboxes). That is the tenant's own lease; the
  timeout abandons it; no third party is harmed.
- **Residual: a stolen tenant key still squats** — the existing "stolen
  tenant key" threat row (non-custodial by design, ADR-012 §4: no
  recovery backdoor). This amendment neither widens nor narrows it.
- **Residual: the mailbox still withholds** — its only power, unchanged;
  the timeout owns the fail-closed path.
- **The mailbox's chain read stays its own trust decision.** A mailbox
  that skips the verification simply fails to serve honest tenants (its
  own loss — anyone may run one, §4); the Agent's verification is
  unchanged either way, so a lying mailbox cannot make the Agent deploy
  a wrong spec.

### Effect on the rest of this ADR (on acceptance)

- **§4.** `PutEnvelope`'s accept rule gains the signature condition
  ("... and the PUT carries a signature by the lease's `consumer` over
  `sha256("openinfra-envelope-signature-v1\0" || genesis_hash || lease_id
  || sha256(envelope))`, in the runtime's `MultiSignature` shape").
  `GetEnvelope`, the deletion mechanism and the "how the Agent knows
  where to look" paragraph are unchanged.
- **Threat model.** "Mailbox spam" gains the consumer signature as a
  mitigation (only the consumer can fill a mailbox); a new row "Third
  party squats the tenant's mailboxes" is mitigated by exactly that.
  "Mailbox withholds" and "Mailbox reads the envelope" are unchanged.
- **Tests required**, additions:
  1. `PutEnvelope` without a signature: refused.
  2. `PutEnvelope` signed by a non-consumer: refused.
  3. A valid consumer signature is accepted (Ed25519 and Sr25519).
  4. A signature over another `lease_id` or another genesis: refused.
  5. A tampered envelope (the stored bytes ≠ the signed hash): refused.
  6. The same signed PUT re-sent to a second mailbox: accepted (one
     signing, many locators — by design); re-PUT to an already-filled
     mailbox: still refused (the per-mailbox first-write-wins stands).
  7. The Agent's loop is unchanged: a consumer-signed matching envelope
     still deploys; #297's no-veto tests stay green.
  8. The mailbox's `Leases` decoder (the consumer at bytes 32..64) is
     pinned against the runtime's golden fixtures — the same discipline
     the Agent (#284) and `tenantctl` (#297) use — so a future `Lease`
     layout change fails a test instead of silently mis-attributing the
     consumer.
- **Consequences.** `control-plane/cmd/mailbox` verifies the signature
  (Go's `crypto/ed25519` + the Sr25519 verification the control plane
  already carries for ADR-014's wallet login); `tenantctl` signs (it
  already holds the tenant's seed — it signs `schedule_workload`); the
  mailbox HTTP contract gains the signature field (additive on the wire;
  the mailbox is the only consumer of its own PUT shape).
- **Rollout / migration.** The network is a local testnet (#230 gates
  public networks), so there is no deployed mailbox to migrate: the
  contract changes in one step, with **no transition knob** — a knob
  would be a first-write-wins-from-anyone window, i.e. the gap re-opened.
  Rollback = revert the mailbox + tenantctl change; the Agent is
  unaffected either way (it verifies envelopes, never signatures).

## Verification

Read for this document: ADR-043 and ADR-044 (full); ADR-029's Context and section list; ADR-016's
section list; ADR-012 §3–§4. Checked against source: `blockchain/pallets/lease/src/lib.rs:51-70,
116-200`; `blockchain/pallets/provider-registry/src/lib.rs:215-219`;
`blockchain/runtime/src/lib.rs:770`; `control-plane/internal/blockchainbridge/registrar.go:136`;
`control-plane/internal/orchestrator/worker.go:807-816`;
`protocol/proto/openinfra/agent/v1/agent.proto:82-97`;
`control-plane/migrations/000009_users_and_api_keys.sql:31`;
`control-plane/migrations/000011_wallet_login.sql:1,20`; and `blockchain/pallets/scheduling/src/lib.rs`
on branch `feat/onchain-scheduling-slice-1b-pallet-scheduling` (`:529-537,613-619`; not merged; line
numbers refer to its head at the time of writing).
