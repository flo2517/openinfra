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

**Amendment 2 (Accepted, 2026-12-21).** The last root-gated call in the lease lifecycle,
`update_lease_state` under `LeaseOrigin`, is replaced by signed transitions: the provider activates
its own lease, the consumer completes or disputes it, anyone expires it after the deadline, and the
exit from a dispute is governance. The repository owner accepted it explicitly, in-session on
2026-12-21 (« ok », then « ok alors go »; issue #337). It supersedes §5's closing sentence and §7's
root-gated lease transitions; the runtime change is the next code PR and no code ships with this
amendment.

**Amendment 4 (Accepted, 2026-12-21).** The spec salt is derived from the tenant key instead of drawn at random, so no tenant tool stores it. §2's "32-byte random salt" is superseded by Amendment 4 below. The repository owner accepted it by choosing the recommended option on the decision card for ADR-062 Q4 (2026-12-21).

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

The spec carries everything the Agent needs to run the workload: the image, `runtime`, `vm`, `volumes`,
`security_context`, the secret material, and a **32-byte random salt**. The encoding is as built, not
as first drafted: `spec_bytes = salt(32) ‖ proto3-encoded DeployRequest`, with no `WorkloadSpec`
message (Amendment 3, which also lists the secret field).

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

**Encryption.** HPKE (RFC 9180), base mode, X-Wing (hybrid X25519 + ML-KEM-768, ADR-050 §2) +
HKDF-SHA256 + ChaCha20-Poly1305 (Amendment 3). The HPKE `info`
binds the envelope to its context: `"openinfra-spec-envelope-v2\0" || genesis_hash || lease_id`. An
envelope encrypted for one lease therefore cannot be replayed into another lease or another chain.

**A dedicated provider encryption key.** The provider publishes an X-Wing public key (Amendment 3) on-chain
through a new provider-signed call in `pallet-provider-registry` (`set_encryption_key`), stored next to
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

## Amendment 2 — the signed lease lifecycle: `LeaseOrigin` removed (Accepted, 2026-12-21)

*Accepted by the repository owner, in-session on 2026-12-21: « ok » to the three recommendations of
issue #337's decision round, the first being the signed path below, then « ok alors go ». The
runtime and Control Plane change is its own code PR, tracked in #337; no code ships with this
amendment. The rule below does not widen what any actor may do to a lease it is not a party to: it
replaces one root key with the signature of the party each transition already concerns.*

### The gap

After ADR-047 and ADR-044, one root-gated call is left in the lease lifecycle:
`update_lease_state` (pallet-lease, call_index 1), authorized by `LeaseOrigin = EnsureRoot`. It is
the only way a lease becomes `Active` (`Created → Active`), the only way it is `Expired` or
`Disputed`, and the only exit from `Disputed`. Everything else already has a signed path:
`create_lease` and `schedule_workload` (the consumer), `request_completion` (§5, the consumer),
`abandon_unstarted_lease` (permissionless after `DeploymentTimeout`, ADR-038 §2) and
`confirm_deployed_by_provider` (the provider, ADR-044). In production that root key is the Control
Plane bridge's sudo key. While it is needed, kill tests K3 to K5 (ADR-043 §3, "Lease lifecycle")
cannot pass: a network whose leases only move when one operator's key says so is not a network
without a Control Plane. ADR-043 §3 and ADR-049 §2 both already call this origin transitional and
name the destination: *"transitions authorized by the tenant's or provider's own signature
instead of `LeaseOrigin = EnsureRoot`; timeouts permissionless."* This amendment fixes that
destination, transition by transition.

### The rule

| Transition | Who authorizes it | Call (names are indicative) | Conditions |
|---|---|---|---|
| `Created → Active` | the lease's **provider**, by its signature | `activate_lease(lease_id)` | lease is `Created`; `now < end`; the signer is `lease.provider` |
| `Active → Completed` | the lease's **consumer** | `request_completion(lease_id)` | unchanged (§5) |
| `Active → Expired` | **anyone**, signed (fee-paying) | `expire_lease(lease_id)` | lease is `Active`; `now >= end` (the check `update_lease_state` already makes) |
| `Active → Disputed` | the lease's **consumer** | `dispute_lease(lease_id, reason_hash)` | lease is `Active`; the signer is `lease.consumer` |
| `Disputed → Completed` | **governance** (ADR-049 §2, the same origin as escrow's `DisputeOrigin`) | `resolve_lease_dispute(lease_id)` | lease is `Disputed` |
| `Created → (removed)` | **anyone**, after `DeploymentTimeout` | `abandon_unstarted_lease` | unchanged (ADR-038 §2) |

Then `update_lease_state` and `Config::LeaseOrigin` are **removed**, not re-gated: call_index 1 is
retired and never reused (the convention the retired resource-market calls follow), no root arm
remains for any lease transition, and the table above is the whole lifecycle. Every transition into
a terminal state keeps firing `apply_terminal_effects` exactly as today (release of committed
capacity, terminal block, delivery locators), and every transition emits the existing
`LeaseStateChanged` event, so indexers and the Agent's ADR-044 §6 terminal-state watch keep working
unchanged. The runtime moves to the next `spec_version` and `transaction_version` (calls were
removed and added), and the Go side (`blockchainbridge/registrar.go`, the `networkvalidator` fake
chain) is aligned in the same change.

### What each row buys, and what it does not

- **`activate_lease` is the provider's own statement that it started the workload.** It carries
  the same trust as `confirm_deployed_by_provider` (ADR-044), which the Agent already signs with
  its identity key: the provider is the only party that knows whether the container runs. A
  provider that activates without deploying harms only itself: the tenant stops its lease with
  `request_completion` at any time, rewards require the confirmation marker and a tenant-paid
  escrow (ADR-047 §4 and Amendment 1), and ADR-047's validator challenges measure real
  availability. A provider that never activates leaves a `Created` lease, which
  `abandon_unstarted_lease` releases after `DeploymentTimeout` as before; `activate_lease` after
  that point finds no lease and fails. Whether the Agent submits `activate_lease` and
  `confirm_deployed_by_provider` as two calls or the runtime change folds the activation into the
  confirmation is implementation latitude; the rule that fixes the signer (the provider) does not
  move.
- **`expire_lease` is permissionless because it decides nothing.** The deadline is fixed at
  creation and the pallet already refuses the move before `end`; the caller only supplies the
  extrinsic. It stays a signed call: the caller pays the fee (ADR-046), so there is no unsigned
  surface, and both parties have a reason to submit it, since reward settlement needs a terminal
  lease (ADR-047 §4) and capacity release needs it too.
- **`dispute_lease` is the tenant's.** Florian's decision is that the tenant opens the dispute.
  `Active` only, as today. The lease's `Disputed` state is a hold flag, not the money decision:
  the tenant's recourse over funds remains `dispute_escrow` (escrow pallet), which has its own
  post-settlement window. So a tenant that loses the race against a permissionless `expire_lease`
  at the deadline loses nothing it could not already claim through the escrow.
- **`Disputed → Completed` goes to governance, not to a party.** Letting either party leave a
  dispute it is in would void it. ADR-049 §2 already migrates adjudication (`DisputeOrigin`,
  `SuspensionOrigin`, `SlashAppealOrigin`) to the validator quorum; this exit is the same kind of
  act and uses the same origin (`GovernanceOrRoot`, root arm removed with the others after one
  release, ADR-049 §8). A governance proposal that resolves the escrow and one that completes the
  lease are the two halves of one adjudication, and nothing here makes them atomic.
- **The custodial path needs no root.** For a lease the Control Plane created on a custodial
  tenant's behalf, the bridge account IS the `consumer` (ADR-038, Context: the bridge signs `create_lease`), so
  it completes and disputes such leases with the same signed calls any tenant uses. §5's closing
  sentence ("the root-gated `update_lease_state` remains for the custodial path") is superseded:
  there is no longer a root-gated path to remain.

### Effect on the push (Control Plane dispatched) path

In today's flow the Control Plane makes the lease `Active` *before* it dispatches the deploy.
With provider activation the order becomes: lease created, deploy dispatched, the Agent deploys,
submits `activate_lease`, then confirms its own deployment (only a started lease can be
confirmed), and the Control Plane (a Portal) waits for
`Active` in finalized state before reporting the workload `RUNNING`. That is the "real status only
after the Agent confirms" rule the Control Plane already follows, with the Agent's signature as the
evidence instead of the bridge's sudo call. Every Agent mode that can submit transactions (the
Agent already submits `announce_offer` at the end of `join` in any `chain_mode`) submits
`activate_lease`; the Control Plane's `EnsureLeaseActive` stops submitting a transition and becomes
"create the lease, then wait for the provider's activation". An Agent that cannot submit
transactions cannot start a lease, which is the point: no operator key is left that could do it
for it.

### Rollout and rollback (ADR-012 §7, ADR-043 §7)

The network is a local testnet, so there is no deployed lease to migrate: the calls are added and
`update_lease_state` is removed in one runtime upgrade, with no transition knob (a knob would be a
root arm kept alive). Rollback is a convenience path that is re-enabled at a Portal or an Agent,
never a root authority put back into the runtime. Public networks stay gated by #230, as for every
other signer-facing change in this ADR.

### Effect on the rest of this ADR (on acceptance)

- **§5.** Its last sentence (the root-gated `update_lease_state` remains for the custodial path)
  is replaced by the paragraph above.
- **§7.** "Root-gated lease transitions ... keep working" is true only until the runtime change of
  this amendment lands; after it, only the signed rows of the table exist.
- **Threat model.** New rows: *a tenant disputes to hold a provider's capacity* (bounded: a lease
  can enter `Disputed` once, only while `Active`, only by a signer that holds the lease; the hold
  lasts until governance resolves it, and the open question below names the backstop) and *a
  provider activates a lease it did not start* (bounded by the tenant's stop, the confirmation
  marker, the escrow conditions and validator challenges, as above). "A third party moves a
  lease" disappears: no transition remains that an uninvolved party can force, except
  `expire_lease` after the deadline, which only records a fact the chain already knows.
- **Tests required**, additions:
  1. `activate_lease` by the provider moves `Created → Active`; by any other account, by the
     consumer, and by root: refused (`NotTheProvider` or the origin error).
  2. `activate_lease` on a non-`Created` lease, and at or after `end`: refused.
  3. `expire_lease` before `end`: refused; after `end` by an unrelated account: `Active → Expired`
     with `apply_terminal_effects` run exactly once; a replay: refused (strict transition, as
     `request_completion`).
  4. `dispute_lease` by the consumer moves `Active → Disputed` and emits the reason hash; by the
     provider, by a third party and by root: refused; on a non-`Active` lease: refused.
  5. `resolve_lease_dispute` by a signed account: refused; through a governance proposal
     (timelock respected): `Disputed → Completed` with terminal effects once.
  6. `update_lease_state` no longer exists in the runtime metadata, and `LeaseOrigin` no longer
     appears in `blockchain/runtime/src/lib.rs`.
  7. The Control Plane lease flow of suite 60 passes with no `Sudo` call in the bridge's lease
     path (an assertion on the submitted extrinsics), and the kill test K3 to K5 rows run with the
     Control Plane absent.
  8. The Agent's call encodings for `activate_lease` are pinned against the runtime's golden
     fixtures, as `confirm_deployed_by_provider` and `abandon_unstarted_lease` already are.

### Open question for the repository owner

1. **A backstop for a lease held in `Disputed`.** A tenant can hold a provider's committed capacity
   past `end` by disputing, until governance acts (about three hours of voting plus the one-day
   timelock at the earliest). **Recommended answer: none for now.** The hold needs a lease the
   tenant pays fees for, the money question lives in the escrow, and governance resolution is
   already the accepted exit. If testnet evidence shows disputes used to squat capacity, a later
   amendment adds a long permissionless completion (for example a fixed number of blocks after
   `end`), still without deciding who is paid.

## Amendment 3 — the spec encoding and the encryption KEM match the code (Accepted, 2026-12-18)

Accepted by the repository owner as ADR-062 Q11 (spec message) and ADR-051 Q12 (ADR-045 wording), on
2026-12-18. This amendment writes that decision into the text. It changes no code, no commitment and no
on-chain data.

### The gap

§2 describes a `WorkloadSpec` protobuf message in `shared.proto`, with a reserved field for
environment and secret material. No such message exists. §3 names X25519 as the envelope KEM. The
code uses X-Wing. Both are stale text, not a design change.

### The rule

1. **Spec encoding.** `spec_bytes = salt(32) ‖ proto3-encoded DeployRequest`, the pinned form in
   `control-plane/internal/tenantclient/spec.go` (`BuildSpecBytes`) and read by
   `provider-agent/crates/agent-api/src/specdelivery.rs`. The salt is random, as §2 says. The
   commitment `spec_hash = sha256("openinfra-spec-v2\0" || spec_bytes)` is unchanged, so existing
   golden vectors stay valid.
2. **The secret field** is `DeployRequest.secrets` (`protocol/proto/openinfra/agent/v1/agent.proto`,
   field 12), which ADR-051 §3 defines. No environment field exists, and none is added by this
   amendment. Secret material is therefore committed through the same salted hash, never on chain.
3. **Envelope KEM.** X-Wing (hybrid X25519 + ML-KEM-768, ADR-050 §2), in base mode, with HKDF-SHA256
   and ChaCha20-Poly1305. The `info` string in §3 is unchanged. The Agent code is
   `provider-agent/crates/agent-chain/src/hybridkem.rs` and its Go mirror
   `control-plane/internal/hybridkem/hybridkem.go`. Both use the 1216-byte X-Wing public key.
4. **Provider encryption key.** Wherever §3 says "X25519 public key", read "X-Wing public key". The
   key stays separate from the Ed25519 identity key (§3, unchanged).

### What this buys, and what it does not

It makes the written spec match the tested code, so the CLI and the SDKs can be built against it
(ADR-062). It does not change what the chain stores, the commitment, or who can read the spec. The
custodial v1 path is unaffected.

### Effect on the rest of this ADR (on acceptance)

- §2's `WorkloadSpec` description is superseded by rule 1 above. §2's commitment formula stands.
- §3's KEM and key type are superseded by rules 3 and 4.
- Implementation work: none. The code already matches. The one check left is that the on-chain
  `set_encryption_key` field is sized for 1216 bytes. That check belongs to the next runtime PR and is
  not made here.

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

## Amendment 4 — the spec salt is derived from the tenant key (Accepted, 2026-12-21)

Accepted by the repository owner as ADR-062 Q4, by choosing the recommended option on the decision card of 2026-12-21. §2 said the salt is "32-byte random". This amendment replaces that with a derived value. The commitment formula and the encoding are unchanged.

### The rule

1. **Derivation.** `salt = HKDF-SHA256(IKM = seed, salt = empty, info = "openinfra-spec-salt-v1\0" ‖ genesis_hash ‖ u8(len(workload_id)) ‖ workload_id, L = 32)`, per RFC 5869, where the label ends with a NUL byte like every other domain label here, the genesis is the chain's block-0 hash (no cross-chain reuse of a salt), and the length byte fixes the field boundary. The pinned vector in `control-plane/pkg/tenantclient` is the reference for the CLI and the TypeScript SDK. Where:
   - `seed` is the tenant's 32-byte Ed25519 seed (the wallet key of ADR-062 §3). It is the input keying material, not a password. The keystore's passphrase is never an input (ADR-062 §3.2 wraps the seed; the derivation uses the unwrapped seed).
   - `empty` means a salt of HashLen zero bytes, as RFC 5869 §2.2 defines.
   - `workload_id` is the canonical lower-case UUID the tenant validates (`tenantclient.ValidateWorkloadID`), as its UTF-8 bytes, after its one-byte length.
   - `genesis_hash` is the 32-byte block-0 hash of the chain the workload is submitted to.
   - The derivation is implemented once, in `control-plane/pkg/tenantclient` (`DeriveSpecSalt`), and pinned to the RFC 5869 test case 1 vector.
2. **Why two workloads never share a salt.** Each workload has its own `workload_id`. HKDF-SHA256 behaves as a pseudorandom function on the label, so two different ids give unrelated salts, and the same key gives the same salt only for the same id. Two workloads therefore share a salt only if the tenant reuses an id. The rule that stops that is the tenant's: an id names one workload, and every tenant tool generates a fresh UUID for each new workload.
3. **Retries.** A retry with the same seed and the same `workload_id` derives the same salt and so the same spec bytes and commitment (ADR-038 §2). A retry therefore needs the seed and the id, and nothing else. Nothing about the salt is stored, so Terraform state, the CLI's files and the chain hold no salt.
4. **Key rotation.** A rotation (ADR-049 §4) gives the tenant a new key, and the new key derives different salts. It does not change any committed spec: a lease already scheduled keeps its `spec_hash`, and the Agent already holds the envelope. Two consequences follow:
   - A retry of a delivery begun before the rotation needs the **old** seed, to re-derive the old salt. The tenant keeps the old seed until every lease scheduled under it is delivered or finalized.
   - After the rotation, new workloads use the new seed, and their salts are unrelated to the old ones.
5. **One workload id, one spec.** A workload id names one spec. The same seed, chain, id and spec give the same salt and so the same on-chain hash; a retry of the same workload is safe, and a new spec needs a new id. Workload ids are stored on chain, so a later seed compromise reveals every past salt for those ids, not only the current workload's.
6. **Hiding after a key compromise.** The salt hides a spec only while the seed stays secret. Someone with the seed can derive the salts of that key's workloads and test guessed specs against the committed hashes. So a compromised key weakens the hiding of its own workloads, and a rotation (rule 4) limits the exposure to the workloads scheduled under the old key.

### Where this applies

- The Terraform provider (ADR-062 §7) derives the salt through `DeriveSpecSalt`, and nothing in its state carries a salt.
- `tenantctl submit` derives the salt by this rule (rule 1) from the seed, the chain's genesis and the workload id. `--salt-hex` remains an explicit override for a salt the tenant keeps; a retry with the same bytes stays a valid retry. A random salt drawn before this amendment stays valid under §2's commitment.
- The commitment `spec_hash = sha256("openinfra-spec-v2\0" ‖ spec_bytes)` is unchanged, so every existing golden vector stays valid.

### What this does not change

- It changes no on-chain storage, no runtime code and no Agent code. The Agent sees the same spec bytes whether the salt was drawn or derived.
- It does not change who can read a spec; §4's mailbox and §3's envelope are unaffected.
- The `WorkloadSpec` and the KEM text are still governed by Amendment 3.

## Amendment 6 — one v3 commitment for every must-understand field (Accepted 2026-12-21, decided by the coordinator under Florian's delegation)

Status: Accepted 2026-12-21. Decided by the coordinator under Florian's delegation for technical
ADRs (Florian's "Oui", 2026-12-21 22:14 UTC). Florian's money, security and project-goal decisions are
not covered by this delegation.

Context. DeployRequest fields 17 (image layers, ADR-077), 18 (serverless function block) and 19
(database block, ADR-058) add blocks that an Agent built before them would silently drop. Under the
v2 commitment such an Agent would verify the spec and run it as an ordinary workload.

Decision.

1. The domain comes from the spec's own top-level fields. A spec that carries any must-understand
   field (17, 18 or 19) is committed with `sha256("openinfra-spec-v3\0" || spec_bytes)`; every other
   spec with `sha256("openinfra-spec-v2\0" || spec_bytes)`. spec_bytes keep the form of §2 (salt ||
   proto3 DeployRequest). The salt is a fixed 32 bytes: the scan and the decode start after exactly
   that prefix, and no caller passes a length. Specs without those fields keep the v2 commitment, so
   no existing hash changes. Only the chosen domain is computed. A caller never picks one, and no fallback to the other
   domain exists.
2. The list of present fields is covered by spec_bytes, so no separate list hash is needed.
3. A v3-aware Agent admits a spec only when every top-level field it carries is one its build supports:
   a must-understand field first, then any other top-level field number, unknown or not. Under v2, unknown
   top-level fields are accepted as before. The scan reads the raw wire bytes, because generated types
   drop unknown fields silently. Malformed bytes are refused, never skipped and never committed under v2.
4. Limits. The scan reads top-level fields only: fields nested inside a block are not checked by this
   rule, and each block's own decoder is responsible for them. This build supports no must-understand
   block yet, so every v3 spec is refused, and a v2 spec is unaffected.
4a. Group-typed fields (proto wire types 3 and 4) are malformed in both domains. A v2 spec that carries
   one, which an earlier build accepted on the Go side, is now refused on both sides. Both sides refuse
   the same bytes.
5. Shared vectors: `provider-agent/crates/agent-chain/testdata/spec-commitment-vectors.json`. Rust
   (agent-chain `codec.rs`) and Go (`control-plane/internal/specdomain`) each run every case through
   their one commitment function and one admission function. The cases are well-formed for fields 17,
   18, 19 and 20, and include the refusals and the malformed cases. Every case carries the 32-byte salt.
   The set also covers a salt whose first bytes read as a length prefix over the rest of the spec (the
   scan must still see a must-understand field after the salt), a group-typed field, and a spec shorter
   than the salt.
6. A v2 spec (no must-understand field) verifies exactly as before. A test asserts it on both sides.
7. Public helpers. `spec_hash_v2` (Rust) and `CanonicalSpecHashV2` (Go) compute the v2 formula only. They
   are kept for the v2 vectors and are not the commitment: the commitment is `spec_commitment` (Rust)
   and `specdomain.Commitment` (Go), which choose the domain.
8. A lease whose v3 spec an Agent refuses is not confirmed by that Agent, so nothing runs on it there.
   The refusal is recorded and the delivery loop tries the other candidates. Ending the lease stays
   with the tenant's stop request or with expiry, as already defined in this ADR.

Consequence. An Agent that predates this amendment cannot verify any spec with fields 17, 18 or 19.
That is the intended refusal. Such a spec is never run without its block.

## Amendment 7: the tenant may cancel a lease that has not started (Accepted)

Status: Accepted 2026-12-22 by Florian (cancel allowed; the 10-token deposit is lost within the first 200 blocks, everything is returned after). Refs #337.

### The gap

A `Created` lease cannot be ended by its tenant. `request_completion` needs `Active`, and
`abandon_unstarted_lease` needs `DeploymentTimeout` (4096 blocks, about 3.4 h) without a deploy confirmation.
If the deploy never starts, `tenantctl stop` or `terraform destroy` is stuck for that long, with the provider's
capacity, the scheduling deposit, a pending slot and any escrow held.

### The rule

A new signed call, `Scheduling::cancel_unstarted_lease(lease_id)`, accepted when all of these hold:

1. The lease has a scheduling record and the caller is its consumer (the tenant who signed
   `schedule_workload` or `schedule_replica_group`).
2. The lease is `Created`.
3. It has no deploy confirmation.

It then does what abandonment does, at once: it releases the capacity and GPUs, removes the scheduling record
and the delivery locators, frees the pending slot, removes mesh membership, and closes the term
(`end = now`), so `activate_lease` refuses it. The lease keeps the state `Created` with a past `end`, so no
storage encoding changes. A new event, `LeaseCancelled`, tells it apart from abandonment. A replica is
cancelled one lease at a time.

**Escrow.** A `Funded` escrow on the lease is closed in the same dispatch, without waiting for
`RefundWindow`: the reservation not yet charged returns to the payer, and charges already held stay with the
provider. A `Disputed` escrow is not touched; the ruling decides it. `fund_escrow` additionally refuses a
lease whose term has ended, so a funding sent just before the cancel cannot lock money on a closed lease.

**Cost of cancelling.**

- Within `CancelFeeWindow` blocks of scheduling (200 blocks, about 10 minutes at 3 s per block): the base
  scheduling deposit (`SchedulingDeposit`, 10 base units) is burned from the held deposit. The per-byte part
  is returned.
- From then on: the provider is late. The whole deposit is returned.

The normal transaction fee applies in both cases and is not refunded.

### The race with activation

Both calls are ordinary transactions, so their order in the block decides.

- `activate_lease` first: the lease is `Active`, and the cancel fails (`LeaseNotCancellable`). The client then
  uses `request_completion`. `tenantctl stop` and the Terraform provider try that path by themselves.
- Cancel first: `activate_lease` fails (`LeaseEnded`). The provider's Agent may already run the container. It
  stops it when it reads a `Created` lease whose `end` has passed (PR #634, needed for abandoned leases too).

### Abuse

The risk is a tenant who reserves capacity to keep others out, or to make a provider's Agent pull images for
nothing.

- **Holding capacity is not made easier.** At most `MaxPendingPerConsumer` (16) unconfirmed leases, as today.
  Today each one can be held for 4096 blocks for one transaction fee, and abandonment returns the whole
  deposit and refunds its own fee. Holding for `CancelFeeWindow` blocks, cancelling for free and scheduling
  again is allowed, but it holds the same capacity and costs about forty times more in fees (two fees every
  200 blocks against one every 4096) than leaving the lease alone.
- **Fast loops are not free.** Inside the window each turn costs two fees and 10 burned units per lease.
- **Churn is not new.** A tenant can already deploy, stop and deploy again for fees only.
- The burn does not stop capacity blocking, and nothing did before. If blocking has to be prevented, that is
  a separate change to the deposit or to `DeploymentTimeout`.

Nothing goes to the provider or the treasury. Paying the provider would reward one that stalls until the
tenant cancels. No rate limit on chain: more accounts reset it. The provider pays nothing on chain and loses
no reputation.

### What this does not change

`abandon_unstarted_lease` stays, for anyone, after the timeout. Leases created by `create_lease` (no
scheduling record) are not cancellable by this call. A lease that is `Active` is unchanged.

### Alternatives considered

- **Always burn the base deposit:** simpler, and a tenant whose provider never started pays 10 units.
- **A rate limit instead of a burn:** N cancels per account per day. Another account resets it.
- **Do nothing on chain and shorten `DeploymentTimeout`:** simpler, but anyone can then abandon a slow,
  honest deploy.

### Cost of the change

One new call (spec and transaction version bump, as the new last step of the runtime stack), the escrow hook,
the `fund_escrow` check, `tenantctl stop`, the Terraform provider and the SDK exports. No
migration.

### Tests

Cancel by the tenant releases capacity, GPUs, deposit (less the burn inside the window, whole after it), pending slot and escrow. Refused for
another account, an `Active` lease, a confirmed lease, a lease without a record, and a second cancel. Both
orders of activate and cancel. `fund_escrow` refused after cancel. A disputed escrow is untouched.

## Amendment 8 — the push path carries no v2 envelope (Accepted by the coordinator, under Florian's delegation for technical choices, 2026-12-22)

### The gap

Test 6 of "Tests required" assumed a Control Plane relaying a v2 envelope on the push path, and that a
tampered relayed envelope is refused. The code has no such shape. The push `DeployRequest` carries the
spec in clear (`protocol/proto/openinfra/agent/v1/agent.proto`): the sealed envelope exists only in the
mailbox, and only the pull path opens it.

### The rule

- The v3.0 delivery of a tenant-signed v2 spec is the sealed envelope over pull (ADR-044). It is the only
  path that keeps the spec from the Control Plane.
- The push path does not accept v2 envelopes, and no v3.0 deliverable depends on it.
- On the push path the Control Plane sees the spec in clear. Push therefore is not a v3.0 confidentiality
  path. It stays only as the transitional path for v1 workloads, and it is removed once pull is the default
  everywhere (ADR-044 Amendment 2 rollout).

### What this buys, and what it does not

- Test 6 is superseded, not dropped. Its security property (a relay cannot read the spec, and a tampered
  envelope is refused) is tested on the path that carries it: a wrong key cannot open the envelope
  (`TestWrongKeyFails`), tampering is refused (`TestTamperedEnvelope`), and the Agent refuses an envelope
  bound to another lease or chain (`an_envelope_for_another_lease_or_chain_is_refused_not_deployed`).
- Push-path confidentiality is not improved by this amendment. Until push is removed, a v1 spec on push
  is visible to the Control Plane, as it is today.

### Effect on the rest of this ADR

- Test 6 reads: "superseded by Amendment 5; the pull-path tests above cover the property".
- Rollback (ADR-012 §7) is unchanged: the push path keeps its v1 behaviour until it is removed.

## Amendment 9 — rotating the Agent's keys: the key the Control Plane follows, and the end rule (Proposed, 2026-12-24)

Status: Accepted on security's review of 2026-12-24. It replaces the earlier draft of this amendment of the same date and
changes no existing entry. Each slice below is built and read on its own.

**Context.** An Agent holds three keys that a rotation can change: the Ed25519 identity key that signs its account
on chain (ADR-049 Amendment 6, `agent-cli rotate-key`), the X25519 / X-Wing encryption key that tenants seal specs
to (§3), and the ML-DSA-65 seed of the composite signature (ADR-050). `rotate-key` rotates the first two on a
standalone Agent. It refuses an Agent that has a Control Plane. This amendment does not change the TLS key of the
Agent's connection (ADR-027).

**1. The key the Control Plane follows.** The provider's account and the key that signs for it in force are two
values. The account identifies the provider: its id is derived from the account. The key in force is the account's
present key on chain (`Keys::CurrentKey`, or the account itself before any rotation).
- The Control Plane stores, in one transaction, the account, the key in force, the composite public key, the
  rotation counter (`Keys.Rotations`) and the finalized block it read them at. It reads them at one finalized block.
- The counter tells an older key from a newer one: two keys alone do not. A read that shows a smaller counter is
  refused, also after a restart of the Control Plane. A node behind the chain gives an older state, and the counter
  refuses it. The Control Plane never falls back to an older state: without a finalized head younger than the age
  set in its configuration, it refuses.
- Only the key in force signs. Every signature of this provider that the Control Plane checks is checked against the
  key in force: heartbeats, lease renewal, metering statements, event-log entries, the direct connection of a lease,
  and the join. A signature by any other key is refused in each of these places. A client certificate issued under
  the key before the rotation is refused from the read of the new key on.
- There is no overlap window. A window would only serve a thief: the Agent is stopped while it rotates, and it signs
  with the new key only once the chain shows that key finalized. No signature is accepted under two keys at once.
- A signature by a key the Control Plane does not hold causes one new read of the chain before the refusal, limited
  per provider. The refusal can be retried, and the Agent's running containers go on.
- The chain is the source. The Control Plane learns a rotation only from finalized state, and the Agent sends no
  "I rotated" message that the Control Plane must trust.
- How long a stolen replaced key still works: until finality of the rotation plus one scan interval of the Control
  Plane.

**2. ML-DSA seed and the announcement.** A rotation replaces the Ed25519 identity key and the ML-DSA seed in the same
command, under one marker. The composite public key is the Ed25519 half and the ML-DSA half together (ADR-050). The
provider statement carries the genesis, the Ed25519 and the ML-DSA public keys. It does not carry the encryption key:
the encryption key is published on chain by `set_encryption_key`. No TLS key is changed by this amendment.

**3. The order of the steps.** Each step is repeatable after a crash.
1. The next identity key is written to disk, unused. Nothing is signed with it yet.
2. The rotation is submitted on chain, signed by the key then in force (`rotate_once`).
3. The marker file is written, and the Agent adopts the next identity key only when the finalized chain shows it. If
   the chain does not show it by the call's deadline, a start stops waiting and goes on with the key in force, and
   the files stay. `rotate-key` then makes a new key.
4. Under the marker, the encryption key and the ML-DSA seed are replaced (the replaced encryption key is kept under §5;
   the replaced ML-DSA seed goes at once). The marker records which parts of this step are done, so that a restart does
   not make another encryption key or keep another replaced seed. Then the new encryption key is published on chain, and
   the new provider statement is published. Both are signed by the key in force.
5. The marker is removed last.

A crash at any step is finished by the next start, or by the next `rotate-key`. `rotate-key` finishes a pending
rotation and ends there, without a second rotation.

**Mode.** `rotate-key` is accepted for an Agent with a Control Plane only when its chain mode is `pull` or `verify`.
An Agent in `off` does not write to the chain, so it cannot land a rotation: `rotate-key` says so and refuses.

**4. What each reader does after a rotation.**
- The event log: the Agent continues a head signed by a key it held before, when the signature verifies under that
  key, and only when the head is its local head or its own outbox entry. An entry that was accepted but whose answer was
  lost is not sent again. An entry that was not accepted is signed again with the key in force, under a fresh chain
  anchor, except a snapshot, which keeps its own.
- The K9 reader, which checks the provider's attestations at an anchor: it accepts an entry signed by the key in force
  at the entry's anchor block, or by a key that came into force after it. An entry signed by a key replaced at or before
  its anchor block is refused.
- Typed keys (attestation verification and the function call): each key a call names is checked against the key in
  force at the call's block.
- Composite pins (the gateway and `--pin` for tenants' logs): a pin holds the composite public key in force. After the
  rotation the pin of the old composite key is no longer accepted, and the pinning party pins the new one.
- Logs stored before the rotation verify under the old composite key only, which is kept as public data. Logs stored
  after it are signed under the new composite key.
- Metering evidence signed under the old key and not yet settled must be signed again under the key in force before it
  is settled. Otherwise it is not paid.

**5. Erasure: the end rule for the old keys.**
- The replaced identity seed and the replaced ML-DSA seed are erased as soon as the new ones are adopted. Nothing needs
  them. Their public keys stay in the history of §4.
- The replaced encryption seed is erased when both hold: (1) the new encryption key is finalized on chain, and (2)
  every lease of this provider created at or before that block has ended. A lease has ended when it is Completed or
  Expired, or is no longer on chain. A Disputed lease has not ended.
- The Agent reads the leases itself, all of them, at one finalized block, because the chain has no list of leases by
  provider. A read that is cut short erases nothing, and is repeated.
- Each replaced seed has its own block: after two rotations there are two blocks, and each seed follows its own rule.
- Erased means the file and the running Agent's memory.
- A new lease sealed to an erased key, by a tenant who read that key earlier, is refused, and the tenant seals again.
- The same rule applies after a theft. A thief who has the encryption seed could read the leases sealed to it, and
  erasing it earlier would only break leases.

**6. What stays impossible, and the limits.**
- A rotation does not undo what a stolen key signed before it. Until the old key is no longer in force, whoever holds
  it can still sign for the provider.
- A thief who holds the identity key before the rotation can rotate first and shut the owner out (ADR-049 Amendment 6).
- What was sealed to a stolen encryption key can be read by the thief. Tenants of running leases must change their
  secrets.
- A planned rotation does not strand a running lease. Leases sealed to the old encryption key stay readable until §5
  erases it, and that erasure is intended.
- The Control Plane does not adopt a key that the chain does not show, and a rotation does not extend its trust.

**Slices.** Each is its own PR with its own tests.
- A. The Control Plane: the counter and the key in force stored together, the refusals of §1 in each place (including the
  client certificates), and the late-read rule.
- B. The Agent: the steps of §3, the marker, the finish at the next start, the previous keys for the ingress and mesh
  readers, the history of §4, and `rotate-key` behind a Control Plane in `pull` or `verify` only.
- C. The erasure of §5, and the ML-DSA seed and the statement of step 4.

**Tests.**
- An old-key signature is refused at every place of §1, after the read of the key in force.
- A restart of the Control Plane keeps the counter, and a smaller counter is refused.
- A late read, or a head older than the age in configuration, refuses and does not fall back.
- A client certificate issued before the rotation is refused from the read of the new key on.
- A join with the old key is refused, and a join with the new key is accepted.
- A kill after each step of §3: the next start finishes, or starts on the key in force past the deadline.
- A running lease with a secret update, a route, a mesh and an event log, across the rotation.
- The encryption seed is erased by the rule of §5 and not before, including a read that is cut short, and ADR-045 test 9
  passes after the erasure.

## Amendment 10: an ended lease says why (Accepted 2026-12-24, decided by the coordinator under Florian's delegation for technical ADRs)

Refs #800.

A lease that ends gets one entry in `Lease::LeaseEnds`: the reason and the block.

| Reason | The call or event that ended it |
| --- | --- |
| `TenantStopped` | `request_completion` |
| `ProviderClosed` | the escrow accepted the provider's closing statement |
| `TermOver` | `expire_lease` |
| `GovernanceRuling` | `resolve_lease_dispute` |
| `CancelledBeforeStart` | the consumer's `cancel_unstarted_lease` or `close_unstarted_lease` |
| `AbandonedBeforeStart` | `abandon_unstarted_lease`, or `close_unstarted_lease` by another account after the timeout |

The first entry stays. It is written in the dispatch that ends the lease and is kept as long as the lease record.

It is storage and not only an event because a node that prunes old blocks drops their events. A reader gets the
entry from any later block, with a proof.

It decides nothing: no payment, deposit, reward or penalty reads it. The lease record keeps its layout, so there is
no migration. A lease that ended before this version has no entry, and a reader says that the reason was not
recorded. A provider's fault is not a reason: the chain has no such fact.

The tenant's signature stays the proof that the tenant asked (ADR-039 Amendment 3): `TenantStopped` says which call
ended the lease, and the K9 reader still finds that call.

## Amendment 11: a lease of `create_lease` that never started can be closed (Accepted 2026-12-25, by the repository owner: the normal fee only)

Refs #1116.

### The gap

A lease the scheduler created has two ways out before it starts: the tenant's `cancel_unstarted_lease`
(Amendment 7) and anyone's `abandon_unstarted_lease`. Both read its scheduling record. A lease of
`create_lease` has no such record, and no call closes it before its `end`.

What such a lease holds, checked in the code and in the tests:

| Held | Scheduled lease | Lease of `create_lease` |
| --- | --- | --- |
| Provider's CPU, RAM, storage, GPU | yes | no |
| Scheduling deposit, pending slot | yes | no |
| The tenant's escrow, if funded | yes | yes, until `RefundWindow` after the funding |

It can also still be activated until `end`.

### The rule

A new signed call, `Lease::close_unstarted_lease(lease_id)`, accepted when all of these hold:

1. The id is below 2^32 (`create_lease`'s range). A scheduled lease keeps its own two calls.
2. The lease is `Created` and its `end` has not come.
3. The caller is its consumer, or the lease is at least `UnstartedTimeout` blocks old. The runtime sets
   `UnstartedTimeout` to `DeploymentTimeout` (4096 blocks, about 3.4 h), so both kinds of lease wait the
   same time.

It sets `end` to the current block and keeps the state `Created`, as abandoning and cancelling do.
`activate_lease` and `fund_escrow` then refuse the lease. The state is not `Completed` or `Expired`: those two
mean that the lease ran, and the escrow would accept statements for it.

A `Funded` escrow is closed in the same dispatch and the reservation returns to the payer. A `Disputed` one
keeps its ruling. While escrow is paused no money moves, and the tenant takes the refund itself afterwards.

The caller pays the normal fee. Nothing is burned: nobody else's capacity was held.

The Control Plane sends it for its own leases of `create_lease` when their workload is stopped before the start.

A provider that runs the workload of a lease must activate it: once the lease is `UnstartedTimeout` blocks old and still
`Created`, anyone may end it, and the Agent then stops the workload and removes its volumes, as it does for an
abandoned scheduled lease.

### What this does not change

The call adds no storage and there is no migration. `LeaseEnds` (Amendment 10) says who closed the lease. A lease
whose `end` passed by itself needs no closing: it can no longer be activated, and its escrow is refundable after the
window.

### Tests

The consumer closes at once, anyone else only from the timeout on. Refused for a scheduled id, an `Active`,
`Disputed` or `Completed` lease, one past its `end`, and a second time. The escrow comes back whole and the
provider receives nothing; a paused escrow is refundable later; a disputed one is untouched.

## Amendment 13: a started lease that was never confirmed is its provider's to give up

Status: Accepted, 2026-12-30, by the coordinator under the repository owner's delegation. In force from runtime version 48. Changes who may call `abandon_unstarted_lease` (ADR-038 §2).

The call still needs a scheduled lease, no confirmation of the deployment, and `DeploymentTimeout` blocks
since the order. What it does now depends on the lease:

| State | Who may call | What happens to the lease |
|---|---|---|
| `Created` | anyone | its `end` becomes the current block, as before |
| `Active` | its provider | it is `Completed`, with the reason `ProviderClosed` (Amendment 10) |
| `Disputed` | nobody (`LeaseDisputed`) | it waits for its end or for the ruling |
| `Completed`, `Expired` | anyone | only the leftover record is removed, as before |

A provider that activated a lease and could not run it gives the capacity back in one call, and the lease
stops there: nothing more can be billed on it. Another caller is refused with
`NotTheScheduledProvider`. The consumer ends a started lease with `request_completion`, and anyone may
expire it at its end, as today.

The Provider Agent already abandons only its own leases, and the Control Plane only those still `Created`.

Tests: another account and the consumer are refused on a started lease; its provider ends it, once, and
the capacity and the deposit come back once; a disputed lease is refused to everyone.
