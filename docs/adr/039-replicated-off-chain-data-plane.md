# ADR-039: Replicated off-chain data plane

## Status

Accepted (by the repository owner, explicitly, relayed in-session — after reviewing a full summary
of this ADR's decisions and their reasoning, then confirming to proceed with implementation).

Originally written by Claude Code, autonomously, in response to issue #33, held as `Proposed` per
the convention established by ADR-029/036/037/038 until this acceptance. Nothing here is
implemented yet by this ADR itself; issue #33 is unblocked by this acceptance and now carries the
implementation work.

**Numbering note**, following the identical precedent ADR-036/037/038 each already established for
themselves. ADR-012 §6's gate table reserves this design as "ADR-024 — replicated off-chain data
plane," unblocking #33. `039` is the actual next-free ADR number at the time this draft was written
— `git ls-tree` against fresh `origin/main` shows `038` as the highest existing number
(`docs/adr/038-on-chain-workload-orchestration.md`), and `gh pr list --search "docs/adr"` shows no
open PR and no unmerged local/remote branch claiming `039` — not `024`, for the identical reason
every prior gate ADR in this sequence has landed under a different number than its ADR-012
reservation: ADR-012 §6's own "Consequences" policy is *"an unplanned ADR always takes the next
integer... the next accepted ADR of any kind (gate or not) takes the next integer regardless of
what this table says."* This document fulfills the ADR-024 gate's obligation in full: it settles
event log vs. CRDT, deterministic IDs, ordering, snapshots, pruning, and the PostgreSQL-deprecation
criteria, exactly the list ADR-012 §6 names. Every reference below to "the ADR-024 gate" means *this*
document; every reference to "ADR-024" by number, if it ever appears elsewhere, means whatever
ADR-012's table's *reservation* pointed at, not a document that exists.

## Context

Issue #33 asks for a replicated off-chain data plane so no single PostgreSQL instance is required
for critical operational availability, explicitly warning against adding a database casually and
naming seven acceptance criteria (event-log-vs-CRDT justification; deterministic IDs, ordering,
idempotence, conflict resolution, snapshots, pruning, replay; signed state transitions anchored to
finalized chain facts; encrypted private data with explicit key ownership/recovery; reconstructible
caches stay non-authoritative; a named test matrix; measurable SLOs before PostgreSQL deprecation).
It states plainly: *"PostgreSQL remains the MVP authority until this migration is proven."* This ADR
does not flip that rule. It designs the mechanism the rule will eventually be retired against.

### The three-level distinction this ADR must land on level 3 of, stated explicitly before anything else

Established directly with the repository owner before this document was drafted, because it is the
single most important framing decision this ADR makes and the easiest one to get subtly wrong:

1. **Centralized (today).** One PostgreSQL instance, one operator — the Control Plane's own
   database, `AGENTS.md`'s "PostgreSQL is authoritative off-chain," unchanged since ADR-005.
2. **Replicated but still centrally controlled.** Multiple database replicas — a multi-AZ Postgres
   deployment, a read-replica fleet, a Patroni/Citus cluster — all operated by the same single party.
   This improves availability and survives a single node's failure. **It decentralizes nothing**: one
   party still controls every replica, can still silently drop, reorder, or fabricate any record
   across the entire fleet, and no other party can detect it without already trusting that operator.
   A design that stops here does not answer issue #33's actual question — the issue does not ask
   "how do we survive a Postgres failure," it asks how to "replace centralized off-chain state," and
   a same-operator replica fleet is centralized state with better uptime, not decentralized state.
3. **Genuinely decentralized.** Multiple **independently operated** parties each hold a replica of
   the operational history, and no single one of them — including the Control Plane operator itself
   — can unilaterally corrupt, censor, or rewrite that shared history without the others detecting
   it. This is achieved not by a shared consensus cluster (which still requires one party to run and
   trust the cluster's membership) but by making every state transition **signed** (attributable to
   whichever party actually produced it) and **anchored to already-finalized on-chain facts** (which
   are themselves already decentralized, per ADR-011's independently-operated, stake-bonded Network
   Validator set). Verifiability, not consensus-state placement, is what makes this decentralized —
   the exact principle ADR-038 already applied to scheduling decisions (§6 of that document: *"any
   observer with read access to a chain node... can recompute `schedule_workload`'s pure function
   against the same finalized block and get the identical answer... it is one of arbitrarily many
   possible relayers of an already-decided fact"*). This ADR applies the identical reasoning to the
   **operational event history** instead of scheduling decisions: Decision §9 names the concrete
   mechanism.

**This ADR's design lands at level 3, explicitly, with a concrete mechanism (Decision §9), not level
2 dressed up as level 3.** Every design choice below is checked against that bar.

### What is actually true today, read directly from source, not from the architecture docs

**The write pattern is already single-writer-per-subject with explicit total ordering — not a
concurrent multi-writer problem.** `control-plane/internal/workloadapi/postgres.go`, read in full:

- `ClaimNext` (`postgres.go:212-231`) uses `FOR UPDATE SKIP LOCKED` plus a `worker_lease_until`
  fence: exactly one worker process holds the lease to advance a given `workload_id` at any moment,
  and every `Mark*`/`RetryLater`/`AssignLease` write is additionally gated on the exact `version`,
  `worker_id`, and `worker_lease_until` that worker observed when it claimed the row
  (`MarkRunning`'s `WHERE ... version=$3 AND worker_id=$4 AND worker_lease_until>now()`, identical
  shape repeated at every `Mark*` call site). A losing racer gets `ErrConflict`, never a merged or
  reconciled write.
- `AssignLease` (`postgres.go:329-383`) runs inside a `pgx.Serializable` transaction specifically so
  two workers racing to fill the same provider's last slot cannot both observe "capacity still free"
  before either commits — Postgres aborts the loser outright (`isSerializationFailure`), which the
  caller surfaces as a retry, never a merge of two partial capacity commitments.
- A workload runs on exactly one provider at a time by construction (ADR-012 §2's own vocabulary:
  "Worker/Provider... an operator running a Provider Agent"), so `metering_evidence`'s per-
  `(provider_id, workload_id)` monotonic `sequence` (`migrations/000016_metering_evidence_and_
  invoices.sql:31-37`, gated by `metering_cursors`'s row lock before any `sequence > last_sequence`
  check) is produced by exactly one signer for that pair, never two independent Agents racing to
  report the same workload's usage.
- On-chain, `pallet-lease::Lease.state` (`blockchain/pallets/lease/src/lib.rs:51-70`) is a strict
  transition table (`Created → Active → {Completed, Expired, Disputed}`, `Disputed → Completed`)
  enforced by `update_lease_state`'s own `ensure!(matches!(...))` — chain-ordered by construction,
  no concurrent-writer ambiguity possible once a block finalizes.

**This is the load-bearing fact Decision §1 builds the event-log-vs-CRDT choice on.** Every write
this system does today is already serialized to one legitimate next value per subject — by an
explicit fencing token (Postgres), a monotonic sequence (metering evidence), or block finality
(chain state). Nothing in this codebase's actual write pattern needs *merging* two independently
authored, concurrent updates to the same subject; it needs *rejecting* everything but the one
legitimate next step.

**This codebase already has one instance of exactly the pattern this ADR generalizes.**
`metering_evidence` (ADR-029 §6, `migrations/000016_metering_evidence_and_invoices.sql`) is already
an append-only (§header comment: *"nothing in `internal/metering` ever UPDATEs or DELETEs a row
here"*), per-subject-sequenced (`UNIQUE(provider_id, workload_id, sequence)`), Ed25519-signed
(`internal/metering/signing.go`'s domain-separated `signedBytes`, `openinfra-metering-v1\x00`) event
log, with its own append-only rejection trail (`metering_evidence_rejections`, for anything that
fails signature/sequence/bound checks) sitting alongside it rather than silently dropping bad input.
This ADR does not invent a new pattern; it generalizes an already-shipped one from a single subject
class (metering) to the workload-lifecycle and lease-correlation classes issue #33 actually asks
about, and it reuses `internal/metering/signing.go`'s own reasoning for why the signed bytes are a
hand-rolled canonical encoding, not a proto marshal (*"agreement never depends on prost and
protobuf-go producing byte-identical output"*) — the identical concern applies to every event class
below, not just metering.

**The Control Plane's own signing key already exists and is already Ed25519.**
`control-plane/internal/blockchainbridge/registrar.go:382-387`: `"Substrate signer key must use
Ed25519"`, `registrar.account` derived from `privateKey.Public().(ed25519.PublicKey)`. This is the
same key type `agent-core::identity::Ed25519IdentityManager` already uses for every provider, and
the same key type `pallet-provider-registry::Provider.public_key` already stores on-chain. The whole
network already standardizes on Ed25519 for every signer that exists today — this ADR's design reuses
that, introducing no new key type or enrollment ceremony (Decision §3).

**`EventEnvelope` already exists in the wire protocol, unused.** `protocol/proto/openinfra/shared/
v1/shared.proto:171-178` defines `EventEnvelope { event_id, event_type, timestamp, source, payload,
signature }` — and `grep -rl EventEnvelope control-plane --include=*.go` finds **zero** real
consumers. It is a reserved, dormant message with no subject/sequence/anchor fields and no
implementation anywhere. Decision §3 proposes evolving it, not replacing it with a parallel type.

**The actual tenant-private surface is smaller than ADR-012 §3's table implies, read honestly.**
`WorkloadDefinition` (`shared.proto:107-113`) carries `workload_id`, `profile`, `requirements`,
`constraints`, `duration_seconds` — no env vars, no secrets field, nothing resembling injected
credentials anywhere in `agent.proto` or `shared.proto` today (grepped explicitly, confirmed empty).
`worker.go`'s `SCHEDULING` case already calls `decodeDefinition(item.Definition)` — the Control
Plane already fully decodes and reads `WorkloadDefinition` in-process today; it is not currently
treated as opaque, encrypted, or end-to-end-protected from the Control Plane's own view. This ADR is
honest about that starting point (Decision §7) rather than implying an encryption boundary already
exists where it does not.

**Reconstructible caches, confirmed unaffected by this ADR's scope.**
`control-plane/internal/agentmanager/directory.go`'s `RedisLivenessStore` (`HeartbeatPayload`,
`heartbeatKeyPrefix`) holds only a TTL'd heartbeat payload per provider, rebuilt every ~15s from the
Agent's own live report — nothing here is a candidate for replication or authority, and nothing in
this ADR proposes changing that. `control-plane/internal/wireguard/wireguard.go`'s `Manager` holds
in-memory WireGuard peer state (`m.peers`), explicitly reconstructed from an authoritative lease on
`Attach` and torn down on `Revoke`/lease completion — also out of scope, also confirmed unchanged.

### The existing on-chain facts this ADR anchors against — no new on-chain state proposed

`pallet-lease::create_lease` (`blockchain/pallets/lease/src/lib.rs:120-162`) already emits
`Event::LeaseCreated { lease_id, provider, consumer, end }` and `update_lease_state` already emits
`Event::LeaseStateChanged { lease_id, old_state, new_state }` — both real, already-shipped, already
finalized-and-queryable chain facts. ADR-038 (accepted, not yet implemented) adds
`pallet-scheduling::ScheduledWorkloads: StorageMap<[u8; 32] workload_id_hash, LeaseId>`, an even
earlier anchor point once it ships. `pallet-provider-registry::Provider.public_key`
(`blockchain/pallets/provider-registry/src/lib.rs`) is the existing, already-finalized source of
truth for verifying a provider-signed event's signer. **This ADR proposes no new pallet, no new
runtime storage, and no new extrinsic** — Decision §5 anchors exclusively against state that already
exists, which is the minimal, already-justified answer to "does this need genuinely new on-chain
state" (it does not).

## Decision

### 1. Event log, not CRDT — reasoned from this codebase's actual write pattern, not picked by default

**Rejected: CRDTs.** A CRDT earns its complexity when independent, possibly-disconnected writers
must be able to mutate the *same logical object concurrently* and merge divergent results later
without coordination — the canonical cases are collaborative editing, distributed counters, or
membership sets where refusing a write until a coordinator is reachable is unacceptable. Nothing in
this codebase's actual write pattern (Context, above) has that shape: `ClaimNext`'s row-lock fencing,
`AssignLease`'s Serializable-transaction rejection of a losing racer, `metering_evidence`'s
per-`(provider,workload)`-single-signer sequence, and `pallet-lease`'s own strict transition table
all already **reject** a second concurrent write to the same subject rather than needing to **merge**
it. Issue #34 (multi-Control-Plane, the adjacent, still-gated concern) asks for exactly the same
posture at the write-coordination layer: *"no duplicate leases, deployments, stops, rewards, or
reservations under concurrent replicas... deterministic idempotency, leader/failover or leaderless
rules"* — that is a request for coordinated, deterministic single-decision-per-subject semantics,
the opposite of CRDT's automatic-merge model. Concretely, a `workloads` row's fields are
cross-field-invariant-heavy (`migrations/000004_workloads.sql`'s own `CHECK`s: no `RUNNING` without
`container_id`, no `LEASED`/`DEPLOYING`/`RUNNING` without `lease_id`) — a CRDT merge function safe
enough to never produce an invalid combination of those fields under concurrent divergent updates
would have to re-derive the entire state machine by hand, per field, which is strictly more design
and audit surface than "reject anything that isn't the next legitimate step," not less.

**Chosen: a signed, per-subject, hash-chained, append-only event log** — the exact shape
`metering_evidence` already established for one subject class, generalized. Concretely:

```
EventLogEntry {
    subject_type:      enum   // WorkloadLifecycle | LeaseCorrelation | MeteringEvidence | ...
    subject_id:        bytes  // workload_id, or (provider_id, workload_id) for metering
    sequence:          u64    // monotonic per (subject_type, subject_id), starts at 1
    prev_event_hash:   [u8; 32]  // hash of the previous event for this subject; zero for sequence=1
    event_type:        string    // e.g. "SCHEDULING", "LEASED", "RUNNING", "FAILED"
    payload:           bytes     // plaintext for operational metadata; ciphertext for tenant-private data (§7)
    payload_hash:      [u8; 32]
    chain_anchor:      Option<ChainAnchor>   // §5 — absent only when genuinely no chain fact exists yet
    signer_public_key: [u8; 32]  // Ed25519, resolved on-chain (provider) or the CP's own bridge key (§3)
    signature:         [u8; 64]  // Ed25519 over the canonical byte encoding below, not a proto marshal
    recorded_at:       Timestamp // informational only — never the ordering key (ADR-012 §4)
}
ChainAnchor { lease_id: u64, block_hash: [u8; 32] }
```

`event_id` (the acceptance criterion's "deterministic event ID") is **not** a random UUID — it is
`sha256("openinfra-eventlog-v1\x00" || subject_type || be_u32(len(subject_id)) || subject_id ||
be_u64(sequence) || prev_event_hash || be_u32(len(event_type)) || event_type || payload_hash)`, the same domain-separated,
hand-rolled canonical encoding `internal/metering/signing.go`'s `signedBytes` already establishes
for exactly this reason (byte-identical across Go and Rust regardless of each language's proto
marshal implementation). Two independently-constructed replicas that received the same event
compute the same `event_id` without coordinating — the definition of deterministic.

> **Erratum (issue #211, 2026-12-22).** The formula above previously omitted the `be_u32(len(event_type))`
> length prefix before `event_type`. The shipped `internal/eventlog.CoreBytes` has always written it, so the
> code is correct and this text is what changed. Go and Rust must match the shipped encoding byte for byte.
> `SignedBytes` covers a strict superset (core bytes, then `chain_anchor` and `signer_public_key`), as the code documents.

This directly answers the "is this CRDT-friendly, or does the write pattern argue for something
simpler" instruction: it argues for something simpler, and the simpler thing is what this codebase
already partially built.

### 2. Ordering: per-subject monotonic sequence, hash-chained — no new replay scheme invented

Per ADR-012 §4's explicit instruction: *"Generalize the pattern already proven in
`pallet-availability`: a monotonic per-subject sequence checked with `sequence >
LastProofSequence::<T>::get(&provider)`... Every new signed message introduced by a later stage must
carry a subject, a sequence or nonce, and a deadline. No new replay scheme is to be invented."* This
ADR follows that instruction literally: `sequence` is `LastProofSequence`/`metering_cursors.
last_sequence`'s exact shape, generalized from "per provider" / "per (provider, workload)" to "per
`(subject_type, subject_id)`" — no vector clocks, no Lamport timestamps, no hybrid logical clocks.
Global cross-subject ordering is not needed and is not attempted: each subject's log is
independently, per-subject totally ordered (matching the single-writer-per-subject write pattern
§1 establishes), and cross-subject causality (e.g. "this workload's `LEASE_PENDING` event happened
after this lease's `LeaseCreated` on-chain fact") is expressed through `chain_anchor` referencing a
block the chain itself already totally orders — reusing the chain as the cross-subject clock, the
literal text of ADR-012 §4's "Conflict resolution" rule: *"the chain is the tiebreaker: off-chain
replicas converge on the ordering implied by finalized chain events, never on wall-clock time."*
`recorded_at` exists for human/operator legibility only and participates in no ordering decision
anywhere in this design.

`prev_event_hash` hash-chains each subject's own sequence (the same idea Certificate Transparency
logs and `git`'s own commit history use, scoped per-subject rather than globally so verifying one
workload's history never requires downloading the whole network's log — mirroring
`metering_evidence_workload_idx`'s existing per-workload scoping). A replica holding a gap-free,
hash-chain-verified run of events for a subject has cryptographic assurance it has that subject's
*complete*, unmodified history, not merely a valid-looking but truncated or reordered subset — this
is what makes tampering **detectable**, not just replication technically correct.

### 3. Who signs what — reusing existing keys, no new enrollment

- **Provider-attested facts** (deployment confirmation from the Agent's own perspective, metering
  evidence — already shipped per ADR-029 §6, heartbeat-derived liveness) are signed by the Provider
  Agent's existing `agent-core::identity::Ed25519IdentityManager` key, verified against
  `pallet-provider-registry::Provider.public_key`, exactly `internal/metering/signing.go`'s
  `verifySignature` already does for one event class. No new keypair, no new enrollment step.
- **Control-Plane-originated facts** (the state transitions the Control Plane itself decides —
  `SCHEDULING`'s outcome pre-ADR-038, dispatch attempts, `AssignLease`'s capacity decision) are
  signed by the Control Plane's **existing** bridge-account Ed25519 key (`blockchainbridge/
  registrar.go`), the same key already trusted to sign every on-chain extrinsic this system submits.
  Reusing it here is the smallest possible addition — no new key infrastructure, no new trust
  ceremony, and it means an event's signer is checkable against a key whose public half is *already*
  published (on-chain, at `pallet-provider-registry` registration time in the provider case; via the
  bridge account's already-known `Account()` in the Control Plane case).
- **Tenant-attested facts**, once ADR-029 §3/§12's tenant-held on-chain key work lands (named there
  as required, non-optional future work, still absent today), would sign workload-submission events
  directly. Until then, a `WorkloadLifecycle` subject's `sequence=1` event is Control-Plane-signed
  only — named honestly as a gap in §9, not glossed over.

### 4. Idempotence and conflict resolution

**Idempotence**: `(subject_type, subject_id, sequence)` is a hard uniqueness constraint, mirroring
`metering_evidence`'s own `UNIQUE(provider_id, workload_id, sequence)` and ADR-038 §2's
`ScheduledWorkloads` idempotency-key precedent. A duplicate append for an already-occupied
`(subject_id, sequence)` is rejected outright (not silently merged, not silently ignored) — the
appending party must observe the actual current sequence and retry at the correct next value, the
same "no top-up, no silent re-charge" discipline `pallet-escrow::complete_and_payout` already
established for a different kind of duplicate-submission risk (ADR-029 §6).

**Conflict resolution**: because every subject has exactly one legitimate signer-at-a-time by
construction (§1), a "conflict" in this design is never two valid updates that must be merged — it
is always one of: (a) a duplicate/stale sequence (rejected, above); (b) a signature that fails to
verify against the claimed signer's known public key (rejected, quarantined — §6); (c) a
`chain_anchor` that does not correspond to a real, finalized on-chain fact (rejected, quarantined —
§5/§6); or (d) a hash-chain break (`prev_event_hash` does not match the actual previous event's
`event_id`) — evidence of a corrupted, reordered, or tampered replica, surfaced as a hard
verification failure a witness must report, never silently repaired. There is no case in this
design where two divergent-but-individually-valid events for the same `(subject_id, sequence)` both
exist and must be reconciled by a merge function — the sequence uniqueness constraint makes that
structurally impossible by construction, not merely unlikely.

### 5. Anchoring to finalized chain facts — concrete, per event class, honest about the gap

**Concretely, for a workload's lifecycle events once a lease exists**: from `LEASE_PENDING` onward,
every event for that `workload_id` carries `chain_anchor = { lease_id, block_hash }`, where
`block_hash` is the finalized block at which the Control Plane observed the relevant
`pallet-lease::LeaseCreated`/`LeaseStateChanged` event (or, once ADR-038 ships,
`pallet-scheduling::ScheduledWorkloads[workload_id_hash]`). An independent verifier holding only (a)
a replica of the event log and (b) read access to any chain node — not necessarily the Control
Plane's own node — can check: does `lease_id` actually exist on-chain at `block_hash`, for this
`provider`/`consumer`? Is the lease's on-chain `state` consistent with what this off-chain event
claims (e.g. an off-chain `RUNNING` event should never precede an on-chain lease that is still
`Created`, never `Active`)? This is the identical mechanism ADR-038 §6.2 already introduced one field
for (`DeployRequest.scheduling_block_hash`, "purely for audit correlation... upgrades what an
external auditor can do from 'trust the dashboard' to 'independently re-run the same deterministic
check against this exact block'") — this ADR generalizes that one field to every lifecycle event
once a lease exists, rather than inventing a parallel mechanism.

**Witness reporting (issue #645).** An offline witness reports one of three results: verified (every anchor is confirmed against finalized chain state); not verified (an anchor is refused or cannot be checked, or an entry that must carry one has none: any `PROVIDER_ATTESTED` entry, or a workload event from `LEASE_PENDING` onward); or `no chain anchor: not confirmed by the chain` (the history carries no anchor at all, which is valid only for a pre-lease history, and is said in words rather than passing silently).

**Honestly, what cannot be anchored: the `REQUESTED`/pre-lease events.** A workload's very first
event (`sequence=1`, before `AssignLease` has produced a real `lease_id`) has no on-chain fact to
reference yet — there is nothing to check it against. This is not solved by this ADR, and is named
explicitly rather than silently assumed away, the same discipline ADR-038 §1 used for liveness (*"a
real, accepted gap, not solved here"*): a pre-lease event is verifiable only as "signed by a known
key" and "correctly hash-chained" (so it cannot be retroactively inserted or reordered without
breaking that subject's chain), never as "consistent with an independent chain fact," because no
such fact exists at that point in a workload's life. Once `AssignLease` produces a `lease_id`, every
subsequent event closes that gap for everything downstream.

**Metering evidence already has its own anchor** — `lease_id`, per ADR-029 §6 — and needs no change;
this ADR's `chain_anchor` shape is a superset of what `metering_evidence` already implicitly carries.

### 6. Replay, verification, and quarantine — reconstructible caches stay reconstructible, one level up

A new or recovering replica reconstructs its local projection by reading a subject's event log from
genesis (or the latest verified snapshot, §7) forward, verifying at each step: the hash chain
(`prev_event_hash` matches), the signature (against the claimed signer's known public key), and —
where present — the chain anchor (§5). An event failing any check is **quarantined**, not silently
dropped and not silently accepted: a new, append-only `event_log_rejections` table, the direct,
generalized analog of `metering_evidence_rejections` (*"an append-only audit trail of every
submission... never joined into anything billing-relevant"*), recording what failed and why, so a
corrupted or malicious upstream is inspectable evidence, not an invisible gap.

This directly satisfies issue #33's "reconstructible caches remain non-authoritative" criterion by
generalizing, not weakening, the existing rule. Today: Redis is reconstructible from PostgreSQL
(authoritative) plus live heartbeats. Under this design: PostgreSQL's row-shaped tables
(`workloads`, and any future lease-correlation table) become **projections**, reconstructible by
replaying the signed, verified event log — which becomes authoritative — while Redis's role is
completely unchanged, reconstructible from Postgres/live state exactly as today. One authority tier
moves up; the derived-cache discipline that already governs Redis is preserved unchanged, not
invented anew.

### 7. Encrypted tenant-private data — the mechanism this ADR must provide, honestly scoped against what exists today

ADR-012 §3's target placement for "Workload metadata" is *"Encrypted + replicated; only a commitment
hash on-chain"* and issue #33 requires *"encrypted private workload/user data with explicit key
ownership and recovery."* Read honestly against Context, above: **today's actual wire protocol
carries no secrets or env-var field anywhere**, and the Control Plane already fully decodes
`WorkloadDefinition` in-process at scheduling time (`worker.go`'s `decodeDefinition` call in the
`SCHEDULING` case) — there is no existing end-to-end encryption boundary between tenant and Agent to
preserve, because none exists today. This ADR does not claim to close that gap for the CP's own
scheduling-time access (a materially larger change — CPU/RAM/storage/zone fields must remain
CP-readable in plaintext for scheduling to function at all, on-chain or off, per ADR-038 §1's own
finding that the runtime, too, needs these fields readable). What this ADR **does** provide is the
general envelope-encryption mechanism ADR-012 §3 requires for whichever fields are genuinely
tenant-private, applied wherever such a field exists now or is added later (a near-future
secrets-injection feature will need this immediately):

- Each tenant-private payload is encrypted client-side (before it ever reaches the Control Plane, in
  the dashboard or CLI that constructs the submission) under a fresh, per-event symmetric Data
  Encryption Key (DEK).
- The DEK is wrapped (asymmetric envelope encryption, e.g. X25519) under the tenant's own held
  public key — never under any Control-Plane- or provider-held key.
- The event log's `payload` field for such an event carries only: the ciphertext, the wrapped-DEK
  blob, and `payload_hash` (a commitment hash of the plaintext) — never plaintext. This is exactly
  ADR-012 §3's "only a commitment hash... may cross that line" language, applied to the replicated
  log instead of on-chain state, where the identical one-way-erasure reasoning applies: on-chain data
  cannot be deleted (ADR-012 §3's "one-way rule"), and a replicated, witness-held log has the same
  property in practice — anything ever written to it should be assumed permanently retrievable by
  *someone*, so plaintext tenant-private data must never be written to it at all, only ciphertext
  plus a commitment.
- **Erasure** = destroying the tenant's key (or the specific wrapped-DEK blob), the exact mechanism
  ADR-012 §4 already prescribes for every tenant-private class (*"erasure of the key is the erasure
  mechanism where the ciphertext may already be replicated"*) — not deleting the ciphertext itself,
  which may be infeasible once witnesses hold their own copies.
- **Key ownership and recovery are explicitly not solved by this ADR.** Tenants have no on-chain
  identity today (ADR-012 §2's vocabulary table, reconfirmed unchanged by ADR-029 §3/§12), and no
  key-custody or recovery mechanism exists for a tenant-held asymmetric key anywhere in this
  codebase. This ADR specifies the *mechanism* (envelope encryption, DEK-per-event, ciphertext+hash
  in the log) that any current or future tenant-private field must use; it does **not** design key
  generation, storage, backup, or recovery for tenants — that is real, separate, load-bearing work
  named explicitly in Open Questions, not assumed solved by naming the mechanism that depends on it.

### 8. Snapshots and pruning

**Snapshots**: every `SnapshotInterval` events (a tunable, not fixed here) per `(subject_type,
subject_id)`, or whenever a subject reaches a terminal state (`RUNNING`'s final settling,
`COMPLETED`, `FAILED`, `STOPPED`), a signed **snapshot event** is appended — `event_type =
"SNAPSHOT"`, `payload` = the subject's full current projected state, signed by whichever party is
canonical for that subject at that point (the Control Plane for `WorkloadLifecycle`, per §3). A late
or recovering replica joining after genesis need only replay from the most recent verified snapshot
forward, not from `sequence = 1` — bounding catch-up cost regardless of how long a subject's history
has grown, the same "log compaction" idea event-sourced systems generally use, scoped per-subject to
match this design's existing per-subject verification boundary (§2).

> **Deferral: `SnapshotInterval` (issue #213; Accepted 2026-12-22, decided by the coordinator under Florian's delegation).** The periodic trigger above is not implemented. Terminal `SNAPSHOT`s are the only trigger today, and that bounds `WORKLOAD_LIFECYCLE`: each workload is a short run of events that ends in a terminal snapshot. It does not hold for `PROVIDER_ATTESTED` (Amendment 1). That class has one chain per provider with no natural end, so it is the case that needs the interval. Until the interval lands with that class, its chains get no snapshot and are never pruned: they stay complete, but unbounded. The interval trigger (a tunable, a per-subject counter and tests) is built with that class, not before.

**Pruning**: raw events for a subject may be pruned once superseded by a verified snapshot and past
a `RetentionWindow` (a governed, operator-set constant, not fixed here) — but **never** for a subject
whose terminal snapshot has not yet been independently verified by at least one witness beyond the
Control Plane itself, closing off "prune, then claim the pruned history said whatever is convenient"
as an attack a single centrally-controlled pruning schedule would otherwise enable. `event_log_
rejections` (§6) is never pruned on the same schedule — it is the audit trail of *disagreement*, and
pruning it defeats its purpose.

### 9. Who are the independent operators, concretely — and why this ADR does not wait on ADR-017/#34

**This ADR stands alone, decoupled from ADR-012 §6's ADR-017 gate (#34, multi-Control-Plane).**
Stated explicitly, per the task's own instruction to pick one and justify it:

#34 asks for **write-path** decentralization — multiple Control Planes that can each originate new
state, with leader/leaderless coordination, peer admission, and "no duplicate leases/deployments...
under concurrent replicas." That is a strictly harder, separable problem this ADR does not attempt
to solve, and accepting this ADR does not require it to be solved first. What this ADR provides
instead, and what actually answers issue #33's "replicated data plane, no single PostgreSQL instance
required for critical operational availability" without waiting for #34, is the exact move ADR-038
already made for scheduling: **decouple who may verify and replicate a fact from who currently
originates it.**

Concretely: any independent party — a tenant, a third-party auditor, a future second Control Plane
once #34 exists, a public block-explorer-style watchdog — can run a **witness**: a process that
subscribes to the signed event stream (§10), independently verifies every event's hash chain,
signature, and chain anchor (§6), and keeps its own append-only copy. A witness requires no special
relationship with the Control Plane beyond read access to the stream and read access to a chain
node — it does not need to be, or coordinate with, a second Control Plane in #34's sense at all.

This is where the three-level framing (Context, above) resolves concretely, **per event class, named
honestly rather than claimed uniformly**:

- **Provider-attested events** (metering evidence, deployment confirmations) are, today, already
  authored by genuinely independent parties — every registered provider is by definition an
  independent operator (ADR-012 §2's own vocabulary). For this class, level 3 is real *today*: no
  single provider, and no Control Plane relaying a provider's signed evidence, can forge what that
  provider did not sign.
- **Control-Plane-originated events** (the decisions the CP itself makes — pre-ADR-038 scheduling
  outcomes, dispatch attempts) are, today, authored by exactly one key (§3) — **authorship** of this
  class stays centralized until #34 lands, named honestly, not obscured. What this ADR achieves for
  this class *now*, without #34, is **detection, not prevention of the authorship monopoly**: any
  witness holding a verified replica can catch the Control Plane silently reordering, backdating, or
  omitting one of its own events (a hash-chain break, a signature over a fabricated `chain_anchor`
  that does not match what the chain actually finalized, or a gap in an otherwise-sequential replica
  another witness independently holds), and can make that divergence a public, falsifiable,
  reproducible claim — exactly ADR-038 §6's own framing, applied here: *"a divergence... becomes a
  falsifiable, reproducible claim anyone can check, not an assertion resting on the operator's
  word."* This is real, if narrower than full write-path decentralization: it does not stop a
  compromised Control Plane from attempting to censor or fabricate an event, only guarantees the
  attempt is independently detectable by anyone running a witness, the identical "not prevented in
  real time... detected after the fact" honesty ADR-038's own threat model already accepted for its
  own analogous gap (ADR-038 Threat model, first bullet).

**When #34/ADR-017 eventually lands**, a second Control Plane replica becomes, structurally, a
second *event-log writer* — one that must itself follow this ADR's signing, sequencing, and
anchoring discipline, plus whatever leader/idempotency rules ADR-017 layers on top for reconciling
two simultaneous writers. This ADR's mechanism is therefore forward-compatible with #34 without
requiring it: #34 is a natural future *consumer* of the witness protocol this ADR defines, not a
prerequisite for it.

### 10. Storage and replication mechanism — an additive table and an export protocol, not "another database"

Directly answering issue #33's own warning ("do not add a database casually") and `AGENTS.md`'s
gated prohibition this ADR is the accepted door for ("another database, ADR-024, ADR-021"): **this
ADR does not add a new database engine.** The authoritative event log is a new, additive PostgreSQL
table, `event_log`, on the same (today, single) Control Plane instance that already runs Postgres —
insert-only, `UPDATE`/`DELETE` never issued against it, the identical operational shape
`metering_evidence` already has in production today. No CockroachDB, no etcd, no second Postgres
cluster, no new storage engine of any kind is introduced.

What is genuinely new is the **verifiability/export layer**: a streaming export RPC (a new
`protocol/proto` surface, most naturally an evolution of the already-reserved-but-unused
`EventEnvelope` message — extended with `subject_type`/`subject_id`/`sequence`/`prev_event_hash`/
`chain_anchor` fields — rather than a parallel message type; a genuine proto change requiring its own
full consumer analysis at implementation time, per `AGENTS.md`, not attempted here) that any
independently-run witness process can subscribe to (`SubscribeEvents(subject_type, since_sequence)
returns (stream EventLogEntry)`, conceptually) and pull a verified copy from. **A cluster of
mutually-trusting database replicas would not answer level 3 at all** (Context, above) — it would
still be one operator's infrastructure end to end. The witness protocol is the mechanism that
actually lets independent parties hold independently-useful copies, and it is protocol/export
surface, not a second storage engine — the smaller, better-justified addition this gate exists to
permit.

### 11. Rollout: additive dual-write, not a replacement, matching ADR-038's own rollback discipline

Per ADR-012 §7 ("every stage must keep its predecessor operable for one release") and issue #33's
own text ("PostgreSQL remains the MVP authority until this migration is proven"): this ADR's
implementation is **additive**, not a cutover. Every existing `workloadapi.PersistentStore` write
call site (`BeginScheduling`, `AssignLease`, `MarkLeased`, `MarkDeploying`, `MarkRunning`,
`MarkStopped`, `MarkFailed`, `RetryLater`) keeps writing `workloads` rows exactly as it does today,
**and, in the same Postgres transaction** (no distributed-transaction problem — both tables live in
the same database instance for now), appends one corresponding signed `event_log` row. `workloads`
does not become a read-only projection under this ADR; it stays the live, directly-written table it
is today, dual-written alongside the new log. A governed toggle (matching `EscrowPaused`'s and
`OnChainSchedulingEnabled`'s established shape) disables event-log export to witnesses without
affecting `workloads`-table operation at all, so this feature can be operated, monitored, and rolled
back independently of core workload-lifecycle correctness. **Flipping `workloads` to a purely
replay-derived projection, and any actual PostgreSQL deprecation, is explicitly out of scope for this
ADR** — that is a future ADR's decision, gated on the SLOs below being met, not a decision this
document makes for it.

### 12. PostgreSQL-deprecation SLOs — measurable, not yet met, not decided here

Issue #33's own acceptance criterion: *"measurable consistency and availability SLOs before
PostgreSQL deprecation."* This ADR proposes the criteria, does not claim they are met, and does not
itself deprecate anything:

- **Replay fidelity**: every independently-run witness, replaying the same verified log prefix,
  produces a byte-identical projected state (a state-hash comparison, run periodically across every
  live witness) — zero undetected divergence for a full release cycle.
- **Witness diversity and uptime**: at least three genuinely independently-operated witnesses (not
  three processes run by the same party) continuously online for one full release cycle, matching
  ADR-012 §7's "keep predecessor operable for one release" bake-in convention.
- **Latency budget, stated honestly, not assumed free**: p99 event-append-plus-witness-ack latency
  must not regress the existing workload-lifecycle step latency beyond an explicit, stated ceiling —
  per ADR-012 §7's instruction that "each gate ADR must state the latency budget it accepts."
- **Recovery, corruption, and partition tests, passing, not merely designed** — see Tests required,
  below, mapping directly to issue #33's own named scenarios (mixed-version migration, partition,
  node loss, catch-up, corruption, rollback).
- **Erasure verified**: a tenant-initiated key-destruction erasure request (§7) confirmed to render
  the corresponding ciphertext unrecoverable across every live witness within a bounded window.

Until every criterion above is met and independently confirmed, `AGENTS.md`'s "PostgreSQL is
authoritative off-chain" rule stays exactly as it is — this ADR does not weaken it, and does not set
a date.

## Threat model

Enumerated concretely, per this codebase's established convention (ADR-029 §9, ADR-036 §7, ADR-038
Threat model), not gestured at:

- **A compromised or malicious Control Plane silently drops, reorders, or backdates one of its own
  events.** Not prevented in real time — detected after the fact by any witness noticing a hash-chain
  break, a sequence gap, or a `chain_anchor` inconsistent with independently-observed finalized chain
  state (§9). The primary residual risk this ADR carries forward, stated as such, matching ADR-038's
  identical honesty about its own analogous gap.
- **A Control Plane fabricates an entirely new, plausible-looking event for a subject it controls.**
  Closed for any event claiming a `chain_anchor`, once one exists (§5): the claimed `lease_id`/state
  must actually be finalized on-chain, independently checkable by any witness with chain read access.
  **Not closed** for pre-lease events (§5's honestly-named gap) — a fabricated `REQUESTED` event is
  detectable only if it breaks that subject's hash chain (e.g. a later, legitimately-sequenced event
  from a different party doesn't fit), not independently verifiable against a chain fact, because none
  exists at that point.
- **Replay of a stale event.** Closed by the `(subject_type, subject_id, sequence)` uniqueness
  constraint (§4) — a duplicate append is rejected outright, never merged or silently accepted.
- **A malicious or buggy witness reports a false divergence to discredit a legitimate Control
  Plane.** Not specially mitigated by this design — a witness's claim of divergence is only as
  credible as the cryptographic evidence (hash chain, signatures, chain anchors) it can produce
  alongside it; a bare accusation with no verifiable evidence carries no more weight than any other
  unsubstantiated claim. Named as a real, if bounded, griefing surface this ADR does not solve.
- **Tenant key loss.** Named explicitly, not solved: per ADR-012 §4's existing rule ("loss of a key
  without a prior rotation is not recoverable... no escrow, no backdoor"), a tenant who loses their
  encryption key (§7) permanently loses access to any tenant-private payload encrypted under it. This
  ADR does not add key escrow, and ADR-012 §4 already forbids one.
- **Witness collusion / Sybil witnesses.** Out of scope, inherited unchanged from ADR-012 §2's
  already-accepted gap (*"Distinct `AccountId`s controlled by one human are indistinguishable
  on-chain"*) — a set of witnesses secretly controlled by the same operator as the Control Plane
  itself provides no real independent verification, and nothing in this design can distinguish that
  from genuine independence, the same limitation every other ADR in this roadmap already names for
  itself rather than claiming to solve.
- **Event-log growth / unbounded storage.** Mitigated structurally by snapshots and governed pruning
  (§8), bounded the same way `MaxMeteringPeriodSeconds`/`RetentionWindow`-shaped constants already
  bound other unbounded-growth risks in this codebase (ADR-029 §7).
- **Corruption of the authoritative `event_log` table itself** (disk corruption, an operational
  mistake, a bug in the append path). Detected by any witness whose independently-held copy diverges
  from what the Control Plane now serves — the same detection mechanism as deliberate tampering,
  which is the point: this design does not need to distinguish malice from an honest operational
  failure to catch either.

## Tests required (mapping directly to issue #33's named scenarios)

1. **Mixed-version migration.** A witness running an older schema/protocol version can still verify
   and replay events written by a newer Control Plane, or fails closed with an explicit, actionable
   error — never a silent misinterpretation, matching `metering_schema_version`'s existing "explicit
   version, no silent reinterpretation" convention (ADR-029 §1).
2. **Partition.** A witness disconnected from the export stream mid-replay resumes correctly from its
   last verified `sequence` per subject once reconnected, with no gap and no duplicate acceptance.
3. **Node loss.** The Control Plane's own `event_log` table survives a crash-and-restart with no
   torn writes (the same transactional guarantee `workloads` already has today, since both tables
   share one transaction per §11) and no witness-visible corruption.
4. **Catch-up.** A brand-new witness joining after a subject has accumulated a long history replays
   correctly from the most recent verified snapshot (§8), not from genesis, within a bounded time.
5. **Corruption.** A deliberately corrupted event (bad signature, broken hash chain, a `chain_anchor`
   referencing a lease that does not exist on-chain) is quarantined into `event_log_rejections` (§6),
   never accepted into any witness's authoritative projection, and never silently dropped without a
   record.
6. **Rollback.** With event-log export disabled via the governed toggle (§11), `workloads`-table
   operation (the entire existing workload lifecycle, unmodified) continues exactly as it does today,
   verified by the entire existing worker.go test suite passing unmodified.

Plus, not named in the issue but required by this ADR's own design: a cross-witness state-hash
comparison test (replay fidelity, §12) and an erasure test (§7/§12: destroying a tenant's key
renders the corresponding ciphertext unrecoverable, verified across multiple witnesses independently).

## Out of scope

- Any change to `pallet-lease`, `pallet-provider-registry`, or any other pallet — this ADR anchors
  against existing on-chain facts and proposes no new on-chain state (Context, "existing on-chain
  facts" section).
- Multi-Control-Plane write coordination (leader/leaderless rules, peer admission, relay
  authentication) — ADR-017's gate, #34, explicitly decoupled (§9).
- Direct Agent-to-chain access of any kind — ADR-020's gate, untouched by this design; every
  chain-anchor check in this ADR is performed by a witness or the Control Plane, never the Agent.
- Flipping `workloads` from a directly-written table to a purely replay-derived projection, and any
  actual PostgreSQL deprecation — gated on §12's SLOs, a future ADR's decision (§11).
- Tenant key generation, custody, backup, and recovery infrastructure — the encryption *mechanism*
  is specified (§7), the key-management system it depends on is not designed here, named explicitly
  as required future work.
- On-chain checkpoint commitment of the event log's Merkle/hash-chain state (a strengthening
  mechanism briefly considered, not designed) — raised in Open Questions, not decided here.
- A fee, incentive, or reward mechanism for running a witness — nothing in this ADR requires payment
  to operate one, and no such mechanism is proposed.
- Any change to `internal/metering`'s existing, already-shipped evidence pipeline — this ADR builds
  on its pattern, does not modify it.

## Consequences

- A new, additive PostgreSQL table, `event_log` (insert-only, no `UPDATE`/`DELETE`, mirroring
  `metering_evidence`'s existing operational shape), plus its append-only rejection trail,
  `event_log_rejections` (mirroring `metering_evidence_rejections`) — no new database engine.
- A new `protocol/proto` surface: an evolved `EventEnvelope` message (new fields:
  `subject_type`/`subject_id`/`sequence`/`prev_event_hash`/`chain_anchor`) and a new streaming
  export RPC — both requiring full consumer analysis at implementation time, per `AGENTS.md`, not
  attempted here.
- Every `workloadapi.PersistentStore` write call site in `internal/orchestrator/worker.go` and
  `internal/workloadapi/postgres.go` gains one additional, same-transaction `event_log` append per
  state transition — `workloads` itself is otherwise unmodified.
- A new, required, non-optional dependency named but not built by this ADR: a witness reference
  implementation, so "any independent party can run one" is a real, exercisable capability at
  implementation time, not merely a theoretical option.
- A new, required, non-optional dependency named but not built by this ADR: tenant key custody and
  recovery infrastructure (§7), needed before any genuinely tenant-private data can safely use this
  design's encryption mechanism.
- `AGENTS.md`'s "another database" prohibition is lifted **only** for the specific mechanism this ADR
  describes (an additive append-only table on the existing Postgres instance, plus a verifiability
  export protocol) — it does not authorize a broader class of new storage engines or database
  additions, and any future proposal to add a genuinely separate storage system needs its own review
  against this ADR's reasoning, not an assumption that this door is now fully open.
- `internal/metering`'s existing evidence pipeline is unmodified; this ADR's design is intentionally
  compatible with it (§5's `chain_anchor` shape is a superset of what `metering_evidence` already
  implicitly carries) rather than requiring its migration.

## Open questions for the accepting reviewer

- **Is detection-not-prevention (§9) an acceptable answer for Control-Plane-originated events until
  #34 lands**, or does the reviewer want this ADR to wait on ADR-017/#34 being accepted first so
  write-path authorship, not just verification, is decentralized from day one? This ADR judged
  standing alone as the stronger, ADR-038-consistent choice, but the reviewer may weigh the residual
  centralized-authorship gap differently.
- **Is envelope encryption with entirely unspecified tenant key custody/recovery (§7) an acceptable
  mechanism to accept now**, given the actual key-management system it depends on is explicitly not
  designed here? The alternative — waiting for a full tenant-identity/key-custody ADR before
  accepting any part of this design — would block #33 indefinitely on a separable, harder problem;
  this ADR assumes that trade-off is acceptable, matching ADR-029 §12's identical assumption for its
  own analogous gap, but that assumption is the reviewer's to confirm.
- **Should on-chain checkpoint commitment of the event log's hash-chain state (Out of scope) be
  pulled into this ADR's scope**, strengthening §9's "detection after the fact" into something closer
  to "prevention," at the cost of new on-chain state and a new governance question (who may commit a
  checkpoint, and does that just relocate the single-key trust problem rather than solve it)? This
  ADR judged that a separable, real strengthening worth its own scrutiny rather than folding it in
  here, but it is a legitimate alternative the reviewer may prefer to see designed now.
- **Is `SnapshotInterval`/`RetentionWindow` left as unfixed, governed constants (§8) — rather than
  concrete proposed values, unlike ADR-038's own `MaxSchedulableProviders = 1024` precedent of
  proposing a concrete-if-placeholder number — the right level of specificity for this ADR**, or
  should this document propose starting values the way every other governed-constant-introducing ADR
  in this roadmap already has?
- **Is extending the already-reserved, currently-unused `EventEnvelope` message (§10) the right
  home for this design's wire shape**, versus a wholly new message type that leaves `EventEnvelope`
  untouched for whatever it was originally reserved for? This ADR chose the smaller-surface-area
  option (reuse a dormant reservation rather than add a second, overlapping concept) but no record of
  `EventEnvelope`'s original intended purpose exists in this codebase to confirm that reuse is safe.

## Verification

Checked against source before writing, every file named below read in full unless noted: `AGENTS.md`
(permanent prohibitions, frozen architecture, ADR-gate framing, in full); `docs/adr/
012-decentralization-roadmap-and-trust-boundaries.md` (full file — §2 trust/threat table, §3 data
classification table including "Workload metadata"/"Secrets"/"Audit evidence" rows, §4 cross-cutting
guarantees including the replay-protection and conflict-resolution rules this ADR follows literally,
§6 gate table's exact "ADR-024... Unblocks #33" row and both renumbering-policy "Consequences"
entries, §7 rollback rule); `gh issue view 33` and `gh issue view 34` (full text, every acceptance
criterion cross-checked against a specific Decision subsection above); `control-plane/internal/
workloadapi/postgres.go` (full file — `ClaimNext`'s row-lock fencing, `AssignLease`'s Serializable
transaction, every `Mark*`/`RetryLater` call's optimistic-concurrency `WHERE` clause, confirming the
single-writer-per-subject pattern §1's CRDT rejection is grounded on); `control-plane/internal/
orchestrator/worker.go` (full file — `processOne`'s full state machine, `decodeDefinition`'s
in-process plaintext decode confirming §7's honest scoping, every `PersistentStore` call site §11's
dual-write proposal touches); `control-plane/internal/wireguard/wireguard.go` and `control-plane/
internal/agentmanager/directory.go` (full files — confirmed both stay reconstructible caches,
untouched by this ADR); `control-plane/migrations/` (every filename listed, `000004_workloads.sql`
and `000016_metering_evidence_and_invoices.sql` read in full — the `CHECK` constraints §1's CRDT
rejection cites, and `metering_evidence`/`metering_evidence_rejections`'s exact append-only,
sequenced, signed shape this ADR generalizes); `control-plane/internal/metering/signing.go` (full
file — the domain-separated canonical-byte-encoding pattern this ADR's `event_id`/signature
construction follows directly, and the reasoning for why a hand-rolled encoding, not a proto marshal,
is used); `control-plane/internal/blockchainbridge/registrar.go` (confirmed the bridge account's
signing key is Ed25519, `"Substrate signer key must use Ed25519"` at line 384, the key this ADR's §3
reuses for Control-Plane-originated event signing); `blockchain/pallets/lease/src/lib.rs` (full file
— `Lease`'s strict transition table, `LeaseCreated`/`LeaseStateChanged` events this ADR's §5 anchors
against, confirming no new on-chain state is required); `blockchain/pallets/network-validator/
src/lib.rs` (module doc and event/storage definitions — the independently-operated,
stake-bonded-validator precedent for "genuine multi-party attestation already exists in this
codebase," grounding §9's provider-attested-events claim); `blockchain/pallets/provider-registry/
src/lib.rs` (grepped — `Provider.public_key`, `ProviderStatus`, confirming the existing on-chain key
registry this ADR's provider-signature verification reuses); `docs/adr/
029-metering-billing-escrow-settlement.md` (full file — the signed-evidence, hash-anchored,
domain-separated-encoding precedent §1-§6 build on directly, and its own honest-gap-naming
discipline this ADR's §7/§9 follow); `docs/adr/038-on-chain-workload-orchestration.md` (full file —
the "verifiability, not consensus-state placement, is what makes this decentralized" reasoning this
ADR's entire three-level framing and §9 apply to the operational event history instead of scheduling
decisions, `scheduling_block_hash`'s exact precedent §5 generalizes, and its own numbering-note and
partial-fulfillment-of-a-gate format this document's Status section follows); `docs/adr/
036-provider-slashing-economics.md` and `docs/adr/037-content-addressed-frontend-distribution.md`
(numbering-note precedent this document's own numbering note follows); `protocol/proto/openinfra/
shared/v1/shared.proto` (`WorkloadDefinition`/`ResourceRequirements`/`WorkloadConstraints`/
`EventEnvelope` message definitions in full — confirmed `EventEnvelope`'s exact current shape and
zero real consumers via `grep -rl EventEnvelope control-plane --include=*.go`, confirmed no
env-var/secrets field exists anywhere on the wire today, grounding §7's honest scoping);
`protocol/proto/openinfra/agent/v1/agent.proto` (grepped for env/secret fields, confirmed absent);
`docs/adr/` directory listing against fresh `origin/main` (`git ls-tree`, confirming `038` is the
highest existing number) and `gh pr list -R flo2517/openinfra --search "docs/adr" --state all` plus
local/remote branch listing (confirming no open PR or unmerged branch claims `039`).

Refs #33. Related: #34 (multi-Control-Plane and scheduling relays — explicitly decoupled, §9; this
ADR's witness mechanism is forward-compatible with, but does not require, #34's acceptance), ADR-012
(§3 data classification — this ADR's target for "Workload metadata"/"Audit evidence", §4
replay-protection and conflict-resolution rules followed literally, §6 gate table, §7 rollback
discipline), ADR-011 (Network Validator precedent for genuine independent, stake-bonded, signed
attestation — the model §9 names as already real for provider-attested events), ADR-029 (metering
evidence's already-shipped signed-append-only-log precedent this ADR generalizes, and its
domain-separated canonical-encoding convention reused directly), ADR-038 (the "verifiability, not
consensus-state placement" decentralization principle this ADR applies to the operational event
history instead of scheduling decisions, and `scheduling_block_hash`'s precedent generalized by
§5's `chain_anchor`).

## Amendment 1 — provider-attested subject class (Accepted, 2026-12-21)

### Status

Accepted by the repository owner in the project thread on 2026-12-21, choosing this option over sharing the workload chain or deferring Agent emission. This amends §1 (subject classes) and §3 (who signs what). It does not change §2, §4, §5, or §6.

### Context

§3 says Agent-attested facts (deploy and stop outcomes, metering evidence) are signed by the Provider Agent's own identity key. Issue #339 (K9) needs that to exist, so that any party can rebuild a workload's state without the Control Plane.

The sequence is per (subject_type, subject_id). The Control Plane already appends its own signed entries to each workload's `WORKLOAD_LIFECYCLE` chain (`workloadapi`'s Mark* writes). If the Agent also wrote there, its sequence numbers would collide with the Control Plane's entries, and one side would be rejected. Neither can see the other's head.

PR #456 added ingest for provider-signed entries. It accepts only `WORKLOAD_LIFECYCLE`, so it cannot carry Agent attestations without this amendment.

### Decision

1. **A fourth subject class, `PROVIDER_ATTESTED`.** Its `subject_id` is the UTF-8 bytes of `"<provider_id>:<workload_id>"`. Only that provider writes that chain, so sequence and prev_event_hash are unambiguous.
2. **Ingest rule.** `SubmitProviderSigned` accepts `PROVIDER_ATTESTED` only when the `provider_id` prefix of `subject_id` equals the submitting provider. It also requires that provider to hold the workload (`workloads.provider_id`), the same check `WORKLOAD_LIFECYCLE` already has. Signature, signer, hash-chain, and anchor checks are unchanged.
3. **Schema.** Migration `000030` widens `event_log.subject_type`'s CHECK constraint to include `PROVIDER_ATTESTED`. `ROLLBACK.md` has the inverse.
4. **Agent chain heads.** The Agent keeps a head per subject and advances it only after the Control Plane accepts the entry, so a failed submission retries at the same position. Heads are persisted to disk (see the Agent note below).

### Consequences

- The Control Plane's `WORKLOAD_LIFECYCLE` chain and each provider's `PROVIDER_ATTESTED` chain have one writer each. No sequence collides across them.
- A witness follows two chains per workload to rebuild its full history. This is the cost of separate writers.
- *Superseded by the addendum below:* attestations are anchored. `DeployRequest.scheduling_block_hash` is the scheduling decision's block, not the lease's creation block, so it is not used as an anchor. Ingest accepts unanchored entries. This is a named gap.

### Tests required

- An owning provider's attestation is stored (Postgres).
- An attestation whose provider prefix names another provider is refused and recorded (Postgres).
- Workload ownership is still required (the `WORKLOAD_LIFECYCLE` cases cover the shared path).
- Agent: sequence and prev_event_hash link per workload; a failed submission does not consume a sequence; a stored head that is corrupt makes signing refuse rather than restart at sequence 1.

### Open questions

- Should `PROVIDER_ATTESTED` entries carry ADR-050 composite signatures? Today they are dropped at ingest, as for all provider-signed entries.

### Addendum: emission on deploy and stop (Proposed, 2026-12-22)

Status: Proposed. The coordinator decides technical ADR changes under the repository owner's delegation. This addendum adds to Amendment 1. It does not change §1 to §6.

Context. The subject class, ingest rule and persisted Agent heads above are on main. What was missing was the Agent emitting its deploy and stop outcomes, and an anchor for them. The consequence noted above, that attestations carry no anchor, is now closed by the decision below.

Decision.

1. **Emission is off by default.** The Agent emits `PROVIDER_ATTESTED` entries for deploy and stop outcomes only when `OPENINFRA_AGENT_ATTESTATION_ENABLED` is exactly `true`. Without it the Agent sends nothing new. Turning it on is a rollout step, not a code change.
2. **Anchor from the chain, not from the scheduler.** Before it signs an attestation, the Agent reads the lease on chain at the finalized head, and anchors the entry to that finalized block (§5). The anchor shows that the lease existed at that block. It does not claim the lease's creation block. Without a chain verifier the Agent attests nothing, since there is no lease to anchor to.
3. **Heads are persisted.** Each subject's head is written to disk before the call returns and moves forward by exactly one sequence. A corrupt stored head makes the Agent refuse to sign. It never restarts a chain at sequence 1.
4. **Sign once, send the stored bytes.** Deploy and stop do not wait on the network: the request is persisted and queued, and a worker signs it. The signed envelope is written to a per-subject outbox before its first send. Every retry sends those same bytes. The Agent signs nothing new for a subject until the entry before it is acknowledged, so a subject's entries are sent in order with no gap. A head advances only on acceptance.
5. **Retry on a clock until accepted; refuse explicitly.** A failed send is retried with the same bytes on a capped clock, however long the outage lasts. Only an explicit refusal in the Agent's own checks (a head that disagrees with the Control Plane, or a proof that does not verify) stops a subject, with a visible error, until the next start. A refusal is never retried on the clock.
   **Known limit (EA7), today's behaviour.** The Control Plane's own refusal of an entry (for example a taken sequence, or an anchor that is not finalized) comes back as an error that the Agent cannot yet tell from an outage. The Agent therefore retries that same entry on the capped clock, and it does not stop the subject. The distinct code for a taken sequence (`AlreadyExists`) is returned by the Control Plane but not yet read by the Agent. Until the fix lands, three things hold:
   - One worker serves every workload of the Agent, and the queue is replayed in order. One refused entry, or one lease without an anchor, therefore holds back the attestations of all the Agent's workloads, and that holds also after a restart.
   - At 10,000 waiting requests, new ones are dropped (and logged).
   - Each retry writes a rejection line at the Control Plane, without end, for as long as the refusal lasts.
   The planned fix: the Agent recognises a permanent refusal and stops that entry's subject only, persisted across restarts, so a stopped subject never delays the others, and the retries of an outage back off on the capped clock. The stop is recorded for the operator. The Agent never signs a second entry at a used sequence to get past a refusal.
6. **Head check before signing.** Before the first signature for a subject in each run, and whenever the Agent has no local head for it, the Agent reads the Control Plane's head for that subject (`GetProviderSubjectHead`, read-only). The head must carry the Agent's own valid signature. A head ahead of local state is adopted, which covers a restored disk. A head behind or diverging is refused. With no local head and no answer, nothing is signed.
   **Known limit (EA4b), today's behaviour.** With a local head and no answer, the Agent today goes on from its local head without the Control Plane's answer. If the Control Plane has moved past that local head, the Agent then signs a second, different entry at a sequence already used. The planned fix: the Agent signs nothing for a subject until the Control Plane has answered the head read for it. A failed read means wait and retry on the capped clock.
7. **Bounded queue.** The pending queue has a fixed limit. Past it, new requests are refused and logged. Nothing already pending is dropped.

Consequences.

- Attestation is now a deliberate, switchable behaviour of the Agent. Operators who have not enabled it see no change.
- The anchor proves a lease existed at a finalized block. A verifier that needs the creation block still needs another source for it.
- Known limit, no local head. An Agent that has lost its local state relies on the Control Plane's head. If the Control Plane holds an older head that the Agent really signed, the Agent can continue from it and sign a second entry at a sequence already used. The Agent cannot detect this alone. It would be shown by an external witness, or by anyone holding both entries. The limit is accepted until witnesses exist (EW1).
- Switch. The Agent emits nothing new unless `OPENINFRA_AGENT_ATTESTATION_ENABLED` is exactly `true`. Both known limits above (EA7 and EA4b) hold for as long as that switch is on, so the switch stays off until both fixes are in.
- Queue bound. Under a long outage the queue can fill. Entries refused at the bound are logged, and nothing signed is dropped.

Tests required.

- With the flag unset, a deploy or stop produces no entry (Agent, unit test).
- With the flag set, the entry carries an anchor from the finalized read, and its sequence links to the stored head (Agent, unit test).
- A stored head that is corrupt makes signing refuse (Agent, unit test, already in place).
- A deploy completes while the Control Plane is unreachable, and the entry is sent later (Agent, unit test with the queue).
- Outage between deploy and stop: the stop is not signed before the deploy is acknowledged, and both are sent in order (Agent, unit test).
- A lost answer: the same bytes are sent again (Agent, unit test).
- A crash after acceptance: the entry is sent again unchanged, and the head advances once (Agent, unit test).
- A restored disk adopts the Control Plane head only when the Agent's own signature verifies, and refuses a head it did not sign (Agent, unit test).
- With no local head and no answer, nothing is signed; with a local head, the Agent goes on (Agent, unit test).
- The queue bound refuses new requests and keeps the pending ones (Agent, unit test).
- An identical resend is answered as a success before the anchor is read (Control Plane, unit test).

Open questions.

- Whether the anchor should instead name the lease's creation block, once the Control Plane records it. This needs a decision by the coordinator.

## Amendment 2 — snapshots for the provider-attested class (Accepted 2026-12-22, decided by the coordinator under Florian's delegation)

This amendment answers issue #213 for one class. It supersedes §8's deferral of `SnapshotInterval`
for `PROVIDER_ATTESTED` only. `WORKLOAD_LIFECYCLE` keeps its terminal-snapshot trigger.

1. **Trigger.** A provider's chain takes a snapshot once `ProviderSnapshotInterval` (256) entries
   have been appended since its last snapshot. The interval is a constant in code, not a tunable.
   The count comes from sequences alone: the sequence of the last snapshot and the sequence of the
   newest entry. No counter is persisted.
2. **Shape.** `event_type` is `SNAPSHOT`, in the same `PROVIDER_ATTESTED` subject as the entries it
   covers. It is signed by the provider's Agent key, like every attested entry. Its payload is
   `{covered_sequence, covered_event_id, anchor_sequence}`, with unknown fields refused.
   `covered_sequence` is the entry the snapshot follows, `covered_event_id` is that entry's event id,
   and `anchor_sequence` names the entry whose lease anchor the snapshot reuses.
3. **Anchor.** The snapshot carries the chain anchor of the entry at `anchor_sequence`, and that
   entry is the last covered entry that carries one. The anchor proves that this lease existed at a
   finalized block. It does not prove the whole chain.
4. **Control Plane check on receipt.** `SubmitProviderSigned` refuses a snapshot unless
   `covered_sequence` and `covered_event_id` match the entry just before it, the snapshot chains from
   that entry, and its anchor equals the anchor at `anchor_sequence`. A refused snapshot is recorded as
   a rejection.
5. **Verifier.** `attestationverify` checks each snapshot in an export against the entries it names
   (`VerifyProviderSnapshots`). A snapshot whose covered or anchor entry is missing is refused.
6. **Pruning.** Pruning a provider-attested chain is refused in code (`ErrProviderChainPruneBlocked`)
   until the external-witness ack path (EW1) exists. A snapshot therefore bounds nothing yet. It
   makes a chain resumable, and pruning waits for EW1.
7. **Agent emitter.** The Agent emits the snapshot on its own branch, through the same pending queue
   as other attestations, so a crash cannot lose it. That work follows this amendment.

## Amendment 3 — the tenant's signatures are its finalized calls (Accepted 2026-12-23, by Florian)

Status: Accepted by Florian, the repository owner, on 2026-12-23: a tenant's finalized calls on chain are its signature.

Context. A lease's scheduling call carries a version as an argument, not as state. A version 2 call is signed by the consumer's account key, and `schedule_workload` and `request_completion` are finalized in blocks. On the custodial paths the Control Plane's bridge account signs the scheduling and stop calls. The chain proves only that the signing account signed; it does not prove that the account is a tenant. The event log holds no tenant entries and no tenant key.

Decision.

1. **Scope.** K9 finds the lease's scheduling call: the call in the scheduling block whose first argument equals the lease's `resource_hash` and which is signed by the lease's consumer. Three results:
   - exactly one such call, version 2: checked against the tenant's signature, the proof for v3.0 over pull;
   - exactly one such call, version 1: reported as `custodial, no tenant signature`, never as passed;
   - none, or more than one (a version 1 call that made the lease and a version 2 call that failed): reported as `not verified`.
   The same rules read the scheduling block as the completion block below: a call counts for one lease only, and the result does not depend on the order of the block.
   A configured bridge account forces `custodial, no tenant signature`, because the bridge can also sign version 2 calls. The result names the consumer account. It never says "tenant" for an account the chain cannot tie to a tenant.

2. **Commitment.** A `PROVIDER_ATTESTED` RUNNING entry carries the commitment only when the Agent verified it, in the field `spec_commitment`, as 64 lower-case hex characters. The value is the lease's `resource_hash`, which schedule_workload keeps. A lease's commitment is fixed for its life: a change of spec needs a new schedule call and a new lease. Deploy-time secrets are inside the v2 commitment. SecretUpdates after deploy are not. The v1 commitment covers the workload definition and image only.
   The Agent signs only a commitment it verified itself. On the pull path, that is the delivery already checked. On the push path, the Agent reads the lease's commitment from the chain and checks the received spec against it. If it cannot, the entry carries `commitment_status` `not verified` and no commitment field at all, and K9 reports it as unchecked. A hash passed along by the Control Plane is never trusted.

3. **Stop reason.** A stop entry carries `stop_reason`, one of:
   - `TENANT_REQUESTED`. The Agent writes it only when the same test K9 applies has passed for the lease: the lease is Completed, `TerminalLeaseBlocks[lease]` = N, the body of block N holds `request_completion(lease)` signed by the lease's consumer, and N is at or before the anchor block's number. Success is not checked for a direct call: the extrinsic is in a finalized block, so the consumer's signature on "complete this lease" is valid, and the state already says the lease is Completed with terminal block N. If another call completed the lease first in the same block, the tenant still asked. Success of a call is in the block's events, which a pruned node does not keep, so requiring it would need an archive node. "The lease is Completed" alone is not reading the tenant's call.
   - `CONTROL_PLANE_REQUESTED`. Written by the Stop RPC. A Stop RPC that finds the workload already stopped by another path still writes this reason; that is truthful and never a pass. The lease has no requester field, so this cannot be checked on chain. On a tenant-signed lease it gets its own result and is never passed as a tenant stop. On a custodial lease the result is `custodial, no tenant signature`.
   - `LEASE_ENDED`. K9 passes the entry when the lease record's `end` is at or before the anchor block's number AND the lease's state is not Created. Nothing else of the state is read. A lease past its end that is still Active passes; a lease still Created whose `end` an abandon or a tenant cancel pulled to now does not.
   - `LEASE_COMPLETED` (accepted 2026-12-23, decided by the coordinator under Florian's delegation). The Agent writes it when its watcher stops a container of a lease that is Completed at the finalized head, and the lease's `TerminalLeaseBlocks` value N is at or before that head. K9 passes `LEASE_COMPLETED` when the lease is Completed at the anchor and its terminal block is at or before the anchor's number, and nothing else. Who asked is a separate result: `consumer-signed`, `custodial`, `completed by another` or `not verified`, read from the consumer's call. A lease ended by the end date is `LEASE_ENDED`, not this.
   - `GOVERNANCE`, `PROVIDER_STATEMENT`, `PROVIDER_FAULT`, `ABANDONED`. v3.0 implements no check for these. K9 reports them as `not verified`.
   A tenant cancel of a lease that never started (`cancel_unstarted_lease`) has no reason of its own in v3.0. K9 reports the stop as `not verified`. A later amendment may give it a form of `TENANT_REQUESTED`.
   A reason check compares with the anchor, which the provider picks when it signs. K9 proves that the label agrees with the chain, not when the container stopped. A pass is never a proof of uptime.

4. **Reading state.** A call found in a block body does not prove that it succeeded. K9 uses the lease record and `TerminalLeaseBlocks`, which are never removed, and reads only the one block body it needs. No archive node is needed. If that block's body is pruned, K9 reports `not verified`. A tenant call in a block after the anchor does not pass.

   The completion rule, which both the Control Plane's and the Agent's readers implement, is this. A direct `request_completion` signed by the consumer for this lease wins. Otherwise, a wrapped call for this lease by the consumer, or any unknown wrapper in the block, gives `not verified`. Otherwise the result is not found. A call for another lease never counts. The result does not depend on the order of the block. A wrapper is any call that can carry another call: `keys.act_as`, governance proposals, sudo, a batch. A reader that meets a wrapper it does not know reports `not verified`, never a failure, and never skips the wrapper as if it were absent.
   A wrapped call (`act_as`, pallet-keys) is looked at ONLY when no direct call gives a result. A direct call that passes wins. Where no direct call is found but a wrapped one is, the result is `not verified`, never failed: a reader must not turn a passing lease into `not verified` because the block also holds a wrapped call with the same arguments, and anyone can place a failing wrapped call in a block for a fee. The success of a wrapped call is in the block's events, which a pruned node does not keep, and the key history is not read in v3.0. A later amendment may add the route through key history.

5. **Signer.** K9 checks that the entry's signer is the provider of the lease it anchors to. Today the anchor check only looks whether the lease id exists (EA5). The code PR adds the provider check. When the provider has any key history, a signer that does not match is `not verified`, never failed, until K9 reads the key that was valid at the anchor block. A provider that rotated its key must never show as failed: a failure reads as a forged entry, and would be an accusation against an honest provider, backwards in time.

6. **Layout and reader rules.** The payload is part of the signed bytes, so its layout number is signed too. A reader accepts a payload only when:
   - it is byte-equal to the canonical form of what it parsed: keys sorted, no white space;
   - no key appears twice, and no key is unknown to its layout;
   - `layout` is the integer 2 (not 2.0, not "2");
   - `container_id` is 1 to 128 characters of letters, digits, `_`, `.`, `:` and `-`. The builder refuses any other value and writes no entry;
   - the keys of each state are exact: RUNNING has `commitment_status`, `container_id`, `layout`, `state`, and `spec_commitment` only when verified; STOPPED has `layout`, `state` and `stop_reason`. A missing key is `not verified`;
   - `state` equals the envelope's `event_type`;
   - `commitment_status` `verified` comes with a 64 lower-case hex `spec_commitment`, and `not verified` comes with none;
   - `stop_reason` appears on STOPPED and on no other state.
   Anything else is `not verified`, never passed. Unknown values of `layout`, `state`, `commitment_status` or `stop_reason` are `not verified`, so values can be added later without a new layout.
   A second RUNNING on a subject means a restart of a kept container. An entry of the old layout (no `layout` field) is never read as this one.
   The exact bytes of the three layouts (RUNNING verified, RUNNING not verified, STOPPED) are fixed in a vector file that the Rust Agent and the Go reader both test.

Consequences.

- The tenant signs nothing new. The tenant's workflow is unchanged.
- A custodial lease passes only as `custodial, no tenant signature`. That is not a pass for tenant intent.
- The deploy and stop payloads change once, with their layout, before the switch goes on in any environment.
- This amendment replaces the sentence of issue #339 that asks tenants to sign the events they emit. The log holds no tenant entry. A lease scheduled by the Control Plane's account never passes as the tenant's. A tenant action that never becomes a finalized call (a secret update, for example) has no proof here.

What is built (2026-12-23). This list describes the code on main, not the whole design above.

- Scheduling call (point 1): the tenant-call export reads it in the scheduling block, and `observe` prints it as `who_scheduled`: `consumer-signed`, `custodial` or `not verified`. A lease whose value is not `consumer-signed` never gets the verdict `verified`. The export is a node's reading; `observe` does not check it again.
- RUNNING is written on the push path (Deploy RPC) and on the pull path. The commitment is `verified` on the pull path, and on the push path when the Agent checked the spec against the chain.
- STOPPED is written with `CONTROL_PLANE_REQUESTED` (Stop RPC) and `LEASE_COMPLETED` (the pull watcher). No path writes `TENANT_REQUESTED`, `LEASE_ENDED` or the other reasons. The lease-expiry sweep and the closing write nothing.
- `observe` passes one stop reason, `LEASE_COMPLETED`. It reports every other reason as `not verified`, `LEASE_ENDED` and `TENANT_REQUESTED` included, although point 3 defines a check for them. The tenant's stop call is reported separately, as `who_asked`.
- Reading the runtime version at the scheduling block needs that block's state. A node that prunes state after 256 blocks can no longer answer, so an export taken later than that needs a node that keeps old state. Point 4's "no archive node is needed" does not hold for this read.
- The Agent's switch is off by default.

Tests required (in the code PR).

- Scope: one version 2 call; one version 1 call; no scheduling call; two calls for the same lease.
- A RUNNING entry whose `spec_commitment` differs from `resource_hash` fails K9.
- A `not verified` entry carries no commitment value and reads as unchecked.
- `TENANT_REQUESTED` without a successful `request_completion` by the consumer fails. A tenant call in a block after the anchor does not pass.
- `LEASE_ENDED`: before the record's end fails; at the end with the lease still Active passes; at the end with the lease Created does not pass.
- `CONTROL_PLANE_REQUESTED` on a tenant-signed lease gives its own result.
- `GOVERNANCE`, the other unchecked reasons, and `act_as` calls report `not verified`.
- An entry signed by a key that is not the lease's provider fails.
- Each reader rule in point 6 is tested, in Rust and in Go, on the same vector file.
- Lease records and `TerminalLeaseBlocks` are never removed; a lease that never started has no end block.

## Amendment 4 — ingest for a lease its tenant scheduled directly (Accepted 2026-12-23, decided by the coordinator under Florian's delegation)

Status: Accepted, decided by the coordinator under Florian's delegation. This changes point 2 of Amendment 1, for `PROVIDER_ATTESTED` only. Nothing else changes.

Context. Amendment 1 lets a provider write its chain for a workload only when `workloads.provider_id` names that provider. That table is filled only by a submission through this Control Plane. A tenant that signs `schedule_workload` itself (ADR-045) leaves no row there. So the Control Plane refused every entry the Agent signed for such a lease, and the Agent retried for ever. These are the leases K9 is about.

Decision.

1. **The Control Plane's own record decides when there is one.** A recorded workload is accepted only from the provider the record names, as before. The chain is not read to decide who holds it; the anchor check still reads it.
2. **With no record, the lease on chain decides.** The entry is accepted when all of these hold:
   - its class is `PROVIDER_ATTESTED`, and its `subject_id` prefix is the submitting provider's id;
   - it carries an anchor, and the anchor's block is finalized and canonical;
   - the lease at that block names a provider account whose SHA-256 is the submitting provider's id;
   - the workload id is a UUID in its canonical form.
3. **A chain that cannot answer is an outage, not a refusal.** Nothing is stored, no rejection is recorded, and the Agent keeps the same entry and sends it again.
4. `WORKLOAD_LIFECYCLE` still needs the record. Signature, signer, hash-chain and anchor checks are unchanged.

Limit. The chain holds no workload id. This rule proves that the provider holds the lease, not that the lease is for the workload the subject names. A provider can therefore open a chain of its own under a workload id nobody recorded here. It can never write another provider's chain, nor one for a workload recorded under another provider. The RUNNING entry's `spec_commitment`, which must equal the lease's `resource_hash` (Amendment 3, point 2), ties the entry to the lease. It does not tie the workload id to the lease: that hash is public, so a provider could copy it into a chain under another workload id. **A reader therefore starts from the lease number the tenant noted when it scheduled**, reads that lease on chain, and accepts only entries anchored to it. It never starts from a workload id found in a log. Suite 70 does this: the lease number comes from the tenant's own submission.

Before a real network: one workload per lease at ingest, and a maximum size per entry. Neither exists yet.

Tests required. RUNNING then STOPPED stored for an unrecorded workload; a lease held by another provider, an absent lease, no anchor, a workload id that is not a canonical UUID, and `WORKLOAD_LIFECYCLE` are each refused; a recorded workload never reads the chain; an unreachable chain records no rejection; a fork block, a block above the finalized head and a record of the wrong length give no provider.

## Amendment 5 — a notice before a planned stop (Accepted, 2026-12-23)

Status: Accepted, decided by the coordinator under Florian's delegation. This amendment adds a signed NOTICE entry. It changes no existing entry, layout or reader rule.

Context. A tenant learns that its workload has stopped only from the Agent's STOPPED entry, after the stop. For some stops the Agent knows the time in advance. Two cases are known in advance: an escrow that can pay nothing more is stopped one wait (`chain.exhausted_stop_secs`, one hour by default, ADR-029 Amendment 2 §3) after it is first seen; and a lease's term ends at a block that the Agent reads when it deploys. The tenant should read the planned stop before it happens, in the same signed log as the stop.

Decision.
1. The Agent writes a NOTICE entry (event type `NOTICE`, class PROVIDER_ATTESTED, layout 2). Two causes exist:
   - `ESCROW_EXHAUSTED`, written when the escrow is first seen unable to pay. Payload: `{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":<u64>,"state":"NOTICE"}`. `planned_stop_unix` is the notice time plus the wait, in Unix seconds on the Agent's clock.
   - `LEASE_END`, written once when the Agent starts a workload, from the lease's own `end` block. Payload: `{"cause":"LEASE_END","layout":2,"planned_stop_block":<u64>,"state":"NOTICE"}`. The planned stop is the block at which the term ends.
   Keys are sorted, with no spaces. Each cause has exactly one planned-stop key.
2. A NOTICE is not a lifecycle state. A reader reports it beside the lifecycle and does not let it change the state. The state is the last RUNNING or STOPPED entry's, as before.
3. A stop that nobody planned in advance (a provider failure, a governance stop, a stop the Control Plane asks for) is not announced by a NOTICE. It is the STOPPED entry itself, with its reason, at the moment of the stop, as now. The absence of a NOTICE proves nothing: it may mean that none was planned, or that the Agent did not write one (the push path, a restart, a write that failed). A reader must not infer from the absence that no stop was planned.
4. A restart of the Agent writes an escrow notice again, because the wait is counted by the process (ADR-029 Amendment 2 §3). A LEASE_END notice is written at each deploy of the workload.
4a. A notice is never withdrawn. When an escrow is refilled before its planned stop, the Agent writes no entry that cancels the notice: the notice stays in the signed log, and the log then shows whatever the Agent does next, a STOPPED entry or none. A reader must show the notice as the planned stop at the time it names, and must not show it as cancelled.
5. Nothing is added to the chain. The notice is off-chain, signed by the provider like every other entry, and it adds no runtime change.
6. The tenant's reader is `observe` (cmd/observe). It lists each notice with its cause and its planned time, in words: a Unix time with its UTC form for ESCROW_EXHAUSTED, and a block for LEASE_END.

Not in this amendment.
- `tenantctl` does not read notices. It never talks to a Control Plane (ADR-062), and the signed log is read by `observe`. Any tenantctl reader needs a separate decision on its read path.
- The push deploy path (the Control Plane's verified push, `chain_mode` other than pull) writes no LEASE_END notice. The default pull path does. A tenant on a push-deployed Agent reads no LEASE_END notice for that lease. That absence proves nothing about the planned end (see decision 3), and the STOPPED entry remains the record of the stop.
- A LEASE_END notice is the planned end of the term, not a promise. A tenant that stops early is recorded by the STOPPED entry, which has its own reason.

Consequences. An older reader that does not know NOTICE refuses the log, as it refuses any unknown state (attestobserve rejects unknown states by design). The readers in this repository are updated in the same change.

Upgrade notes. Update the readers (observe and attestobserve) before the Agents: a reader that does not know NOTICE refuses every log that carries one, so an Agent on the new version must not write a NOTICE to a log that an old reader has to read.

Tests. The Rust payloads are pinned by the shared vector file `provider-agent/crates/agent-api/testdata/attestation-layout-2.txt`, which the Go reader also reads. The escrow watch test writes one ESCROW_EXHAUSTED notice and stops the workload one wait later. The pull deploy test writes one LEASE_END notice, at the lease's end block, after the RUNNING entry. The Go observer tests show a NOTICE after RUNNING as a listed notice with the lifecycle state unchanged, state the planned time in words, and refuse non-canonical notices (unknown cause, leading zero, extra or missing key, decimal number).

Open questions for the accepting reviewer. (a) Should the Agent also write a notice when a stop is planned by the Control Plane (a drain)? (b) Should the push path write LEASE_END as well, or is pull-only acceptable while pull is the default?

### Measured delays (2026-12-24)

This section adds no rule. It records what was measured, says what makes each delay, and says what a tenant can and cannot count on today.

**Measured.** E2E suite 104, [run 51628188134](https://github.com/flo2517/openinfra/actions/runs/51628188134), one pass per cause, on the development chain with blocks of 3 seconds. The tenant reads the notice in the exported log through `observe` while the container runs. These are single measurements on a test stack, not bounds.

| Cause | Setting | Notice read | Container seen stopped | Read to stop | Planned time to stop |
| --- | --- | --- | --- | --- | --- |
| `LEASE_END` | a term of 100 blocks | at block 264, for a planned stop at block 361 (97 blocks before) | by block 399 | 406 s | 38 blocks, about 2 minutes |
| `ESCROW_EXHAUSTED` | a wait of 90 s, set for the test | 89 s before the planned time | 126 s after the read | 126 s | 37 s |

The default wait of one hour was not measured.

**What makes each delay.**
- `LEASE_END`. The notice is written when the workload starts, so the delay is what is left of the term at that moment. The Agent stops the container at its own estimate of the end block's time plus 2 minutes (ADR-028 §3), and looks every 15 seconds. The estimate counts 3 seconds for each remaining block. When this was measured it was made once, at the start; since ADR-028 Amendment 1 it is made again every minute while the chain can be read.
- `ESCROW_EXHAUSTED`. The Agent looks at each running workload's escrow, then waits 60 seconds before the next look. The notice is written at the first look that finds the escrow exhausted, so up to about a minute after that happens. The planned time, on the Agent's clock, is that moment plus `chain.exhausted_stop_secs` (one hour by default). The stop comes at the first look after the wait, so up to about a minute after the planned time, plus the time the reads and the stop take.
- For both, the entry must also be signed and accepted by a Control Plane before the tenant can read it. The Agent reads the chain to sign it, and retries a Control Plane that does not answer, at most 30 seconds apart. An outage of either takes its whole length off the tenant's delay.

**What a tenant can count on.**
- `LEASE_END`: the block that the notice names is the lease's `end` on the chain, which the tenant can also read there without the notice. The delay is the term itself, with no minimum: a short lease gives a short delay.
- `ESCROW_EXHAUSTED`: the notice names the time from which the Agent may stop the workload for this cause. A restart of the Agent starts the wait again (point 4), which makes the stop later, never earlier. The tenant cannot refill the escrow to keep the workload: the chain takes one funding for a lease and has no call that adds to it. Point 4a covers a refill for the day such a call exists.

**What a tenant cannot count on.**
- A minimum delay for an exhausted escrow. The wait is the provider's own setting. No rule sets its lowest value, and nothing shows it to the tenant before the notice. With `0` the Agent neither warns nor stops for this cause.
- The end block as the earliest stop, in every case. Slow blocks alone no longer bring the stop before it (ADR-028 Amendment 1). Three cases still can: the chain stands still or cannot be read near the end, its blocks take more than twice the planned 3 seconds on average, or the provider's own clock runs ahead of the chain's by more than 2 minutes.
- A notice at all. It needs an Agent with attestation on, in `chain_mode` verify or pull for an escrow and on the pull path for a term (see "Not in this amendment"). Its absence proves nothing (point 3).
- A notice of any other stop. A stop that the tenant, the Control Plane or a failure causes has no notice, and can come before a planned one.

## Amendment 6 — the stop reasons the Agent writes (Proposed, 2026-12-23)

Status: Accepted, decided by the coordinator under Florian's delegation, except open question (a), which stays with Florian. This amendment writes stop reasons that no entry carried before. It changes no existing entry, layout or reader rule. Issue #800 asks for the four stop reasons that no entry carried.

Context. Of the eight stop reasons, the Agent wrote two (`CONTROL_PLANE_REQUESTED` and `LEASE_COMPLETED`). Four others were defined but never written: `GOVERNANCE`, `PROVIDER_STATEMENT`, `PROVIDER_FAULT`, `ABANDONED`. A reason is written only where the Agent itself knows the cause. Where it does not, a false reason would be worse than none.

Decision.
1. `PROVIDER_STATEMENT` is written. When the escrow watch (ADR-029 Amendment 2 §3) stops a running workload whose escrow can pay nothing more, after the wait, the Agent writes a STOPPED entry with that reason, once the stop has succeeded. The stop comes from a tenant that no longer pays: the escrow is exhausted, and the Agent acts on the lapse of funding. This cause alone never justifies a penalty, so the reason is evidence of the stop and not of a breach. Otherwise an honest provider would be signing against itself. Payload: `{"layout":2,"state":"STOPPED","stop_reason":"PROVIDER_STATEMENT"}`. A stop that fails writes nothing; the watch tries again on its next wait.
2. `ABANDONED` is written. When the Agent's abandonment of a lease that never started lands (`abandon_unstarted_lease`, verified in finalized state), the Agent writes a STOPPED entry with that reason. The Agent knows only that the lease did not start in time, and the fault may be its own. It has no workload identifier for it. The Agent files the entry under the commitment the lease's scheduling record carries (`workload_id_hash`), written as `0x` and lowercase hex: subject `<provider id>:0x<hash>`. The scheduling record is read before the abandonment removes it. Payload: `{"layout":2,"state":"STOPPED","stop_reason":"ABANDONED"}`.
   The reader finds the entry from the tenant's spec: it computes the spec's commitment (`sha256("openinfra-spec-v2\0" || spec_bytes)`, the same value the scheduling record carries on the tenant-signed path) and names the subject from it. The commitment is pinned by the shared vector file `testdata/spec-hash-v2.json`, which the Go and Rust sides both read. No change on chain.
3. `PROVIDER_FAULT` is not written by this amendment. The coordinator decided this: the reason carries a penalty from the bond (ADR-029 §4), so the rule is a money rule and stays with the repository owner. See open question (a).
4. `GOVERNANCE` is not written, and this is a limit. No on-chain mechanism ends a lease through governance: `pallet-lease` has no governance stop call, and the governance pallet runs only its allowlisted root calls. An entry cannot be written for a stop that has no mechanism.
5. `TENANT_REQUESTED` and `LEASE_ENDED` are unchanged: no writer, and the reader reports them as before. (`LEASE_ENDED` has both since Amendment 7.)

Limits of the ABANDONED entry, stated in the release notes.
- An abandonment that lands in a process that restarted before the abandonment was seen writes no entry: the scheduling record was already gone, so the Agent has no hash to file it under.
- A custodial (v1) lease's hash is the Control Plane's resource commitment (`openinfra-resource-v1`), which the reader does not compute. Its abandonment is written, but the reader does not find it from a spec yet.
- A lease whose spec arrived and was deployed is not abandoned; the entry for it is the STOPPED entry of its own deploy.

Not in this amendment. The reader's rules for the new reasons are the existing ones: the stop reason is shown, and it is not verified until a check exists for it (Amendment 3, reader rules). The K9 reader has no check for `PROVIDER_STATEMENT` or `ABANDONED`.

Tests. One Rust test per written reason. The escrow watch test stops a workload one wait after the warning and asserts one PROVIDER_STATEMENT entry with the exact bytes; a second test asserts that a stop which fails writes no entry. The abandon test asserts one entry for the lease, under the scheduling record's hash, after the abandonment lands. The Go test finds the ABANDONED entry from a tenant spec through `attestobserve.AbandonedSubject`, and another spec names another subject. The payloads are pinned by `testdata/attestation-layout-2.txt`, which the Go reader also reads.

Upgrade notes. Update the readers (observe and attestobserve) before the Agents: a reader that does not know the new reasons, or the ABANDONED subject rule, must not meet an entry it cannot read. An Agent on the new version writes ABANDONED and PROVIDER_STATEMENT only after its reader is updated.

Open questions for the accepting reviewer. Question (a) stays with the repository owner, because it carries a penalty from the bond.
(a) PROVIDER_FAULT. Proposal, not decided: write it only when the Agent's own enforcement fails on a running workload and the Agent stops that workload itself (for example, its security rules can no longer be applied). Leave a container that exits by itself unwritten until a rule separates a failure of the tenant's program from a failure of the host. The owner decides the rule because the reason carries a bond penalty (ADR-029 §4).
(b) Should a restart before the abandonment is seen (and so before the hash is read) write the entry from the chain's scheduling record, if the record is still there when the watcher next looks? Today it writes nothing in that case.

## Amendment 7 — a signed stop entry when a lease's term ends (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical decisions)

Status: Accepted, decided by the coordinator under the repository owner's delegation for technical decisions, 2026-12-24. Changes point 5 of Amendment 6 for `LEASE_ENDED` only. No payload, layout, signature or ingest rule changes, and nothing changes on chain.

Context. When a lease's term ends, the Agent stops the container and writes nothing. The tenant reads a `LEASE_END` notice (Amendment 5), then a log whose last lifecycle entry still says RUNNING. A stop with no signed entry is a hole in the log.

Why it had no writer, and why that no longer holds. Amendment 3 defined `LEASE_ENDED` and its K9 check, and listed as built that "the lease-expiry sweep and the closing write nothing". Amendment 6 kept that unchanged and gave no reason beyond its own rule: a reason is written only where the Agent itself knows the cause. The sweep does not know it. It stops on the Agent's clock, at an estimate of the end block's time plus two minutes, also when the chain cannot be read, so an entry written at that moment could name an end the chain has not reached. This amendment keeps the rule: the entry is written after a finalized read shows the end, not when the sweep stops the container.

Decision.
1. **What stops the container does not change.** The sweep still stops it on the clock, connected or not (ADR-028 §3).
2. **The entry waits for the chain.** After a stop at the end of the term, the Agent writes STOPPED with `LEASE_ENDED` only when one finalized read shows all of these: the finalized head is at or past the lease's `end`; the lease names this provider; its state is Active, Disputed or Expired. A Created lease never gets it (its `end` may have been pulled in by an abandonment or a cancel). A Completed lease never gets it: its reason is `LEASE_COMPLETED`, by that reason's own rule. ADR-028 Amendments 1 and 2 add a condition: the finalized chain had shown the end before the stop. Payload: `{"layout":2,"state":"STOPPED","stop_reason":"LEASE_ENDED"}`.
   The entry's anchor is a second read of the chain, possibly answered by another node. It is never below the lease's `end`: when the head read for it is, nothing is signed and the entry waits. An entry signed there would never pass point 6, and an entry is never signed twice.
3. **Which stops.** Only the stop of a container (or VM) that was RUNNING: the Agent asks the engine just before it stops it, and in doubt it marks nothing. The sweep also cleans up workloads that crashed earlier; those did not stop because the term ended, and get no entry. Two paths can mark: the sweep's stop at the end of the term, and the pull watcher's stop of a lease that reads Expired. Never a managed database's own record, nor a workload of another chain.
4. **Once, also after a restart.** The Agent leaves a durable mark just before the stop, and the entry needs the workload's record to say Stopped. Every 15 seconds, and at start, a pass reads the chain for each mark. The mark and the entry in the Agent's durable queue are exchanged in one local transaction, so a crash leaves one or the other, never both. The mark is dropped when the lease turns out to be Completed, Created or another provider's. A chain that cannot be read leaves it for the next pass.
5. **Where.** `chain_mode` verify and pull, with attestation on. An Agent in `off` reads no chain and writes no entry.
6. **The reader checks the chain, never the label.** `observe` passes `LEASE_ENDED` by the check Amendment 3 point 3 defines: in the export, read at the entry's anchor, the lease's `end` is at or before the anchor's block number, and its state is not Created. A Completed lease does not pass either, so the two reasons never both pass for one stop: this tightens the check of point 3. Any other reading is `not verified`. An honest entry passes, since its anchor is never below the end (point 2).
7. **Who asked.** Nobody asks for the end of a term. For a `LEASE_ENDED` entry that passes, `observe` reports `who_asked` as `nobody: the term ended` and does not count it against the verdict. The other conditions of `verified` (a scheduling call signed by the consumer, a verified commitment, entries signed by the lease's provider, a lease not disputed) stay as they are.

What a pass means. The chain says the term was over at the anchor. It does not prove when the container stopped, nor that it ran until the end: a provider that stopped early and waited for the end block before signing would pass too. `observe` prints that in the result of the check itself, next to the verdict. This limit exists for every stop reason (Amendment 3 point 3).

Where a hole stays. A lease completed between its end and the entry (the chain was not read for a long time, or the escrow was closed first) gets no entry at all: `LEASE_COMPLETED` is written only for a container that the pull watcher stopped itself. `observe` reads it as `not known`, which proves no fault of either party and rules none out (ADR-028 Amendment 2). A lease completed after the entry was queued and before it was signed gets its entry, and reads `not verified`. When the Control Plane also asks for the stop, its own entry may come first, and the reader shows the first one.

Upgrade. Update the readers before the Agents. An older reader accepts the entry and says `not verified`; nothing is refused. A workload that ended before the upgrade has no mark and gets no entry.

Tests.
- Agent: a workload that crashed before the end, seen or not yet seen by the Agent, gets no mark; the head one block before `end` writes nothing and keeps the mark; an anchor read below `end` signs nothing, then one entry is signed; an unreadable chain writes nothing and keeps the mark; a mark survives a restart and becomes one pending entry, once; Created, Completed, and another provider's lease give none; an Active, a Disputed and an Expired lease at `end` give one, with the exact payload bytes.
- Reader: `end` after the anchor, a Created lease and a Completed lease are `not verified`; Active, Expired at or past `end` pass; a disputed lease keeps the overall reading `not verified`; `who_asked` is not counted for a pass.
- E2E: suite 104 row 1 requires NOTICE before STOPPED, and `LEASE_ENDED` passed by `observe`.

Later. Once the runtime keeps the reason and the block of each lease's end (the step after storage challenges), the reader should prefer that record to the lease's `end`. Nothing here depends on it.

## Amendment 8 — the chain says why a lease ended (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical decisions)

Refs #800. Changes the reader rules of Amendment 3 point 3 for `ABANDONED` and `GOVERNANCE`. No payload, layout, signature or ingest rule changes, and nothing changes on chain.

Context. Until runtime version 45 the chain kept no reason for the end of a lease, so K9 could not check these two. `Lease::LeaseEnds` (ADR-045 Amendment 10) now names the call that ended each lease, and its block.

Decision.
1. **The export carries it.** The tenant-call export (format 4) has `end_reason` and `end_block`, read at the anchor, and the same two at the finalized head. The values are `tenant-stopped`, `provider-closed`, `term-over`, `governance-ruling`, `cancelled-before-start`, `abandoned-before-start`; `not-recorded` for a completed or expired lease with no entry (it ended before version 45); `none` for any other lease with no entry. A reason the exporter does not know is refused.
2. **`observe` always prints it**, as `lease_end` (format 4), whatever the log says.
3. **`ABANDONED` passes** when the chain says `abandoned-before-start`, at or before the anchor. `who_asked` is then `nobody: the lease did not start in time`, and is no reason against the verdict. If the entry's subject is the lease's own `resource_hash` (Amendment 6 point 2) and the log says nothing but `ABANDONED`, the missing RUNNING entry is no reason either: the lease never became active. The verdict then has its own words, `never started: the abandonment is verified, the lease never became active`, and is never the plain `verified`. `observe` exits with 4 for it, 0 only for `verified`. A log with a RUNNING entry for a lease that the chain says was abandoned or cancelled before its start is `not verified`, and so is an `ABANDONED` log with a notice.
4. **`GOVERNANCE` passes** when the chain says `governance-ruling`, at or before the anchor. `who_asked` is then `governance: a ruling ended the lease`. No Agent writes this reason. Amendment 6 point 4 gave as the cause that nothing on chain ends a lease through governance: `resolve_lease_dispute` does.
5. **The anchor and the head must agree.** The chain writes the reason once. An export whose head has another reason or block than its anchor, or has an end at or before the anchor that the anchor does not have, is refused.
6. **A tenant's cancel before the start** has no stop reason in the log, and often no log. The export alone shows it: the runtime writes `cancelled-before-start` only for a call signed by the lease's consumer.
7. **The scheduling call of a lease cancelled or abandoned** is found from the lease's `start`, since its scheduling record is gone. A node that no longer has the state of that block gives `not verified`.
8. **Who asked follows the reason.** When the chain recorded a reason, `who_asked` names the consumer only for `tenant-stopped`; any other reason of a completed lease reads `completed-by-other`. The consumer's request is found by its signature, and its success is not read (Amendment 3 point 4). A lease with `not-recorded` is read as before.
9. **`LEASE_ENDED` keeps its check** (Amendment 7 point 6). A term ends without any call, and the chain then has no reason for it.

Limits.
- `observe` reads one log. An `ABANDONED` entry is filed under the lease's `resource_hash`, a RUNNING entry under the workload id: a RUNNING entry the provider signed for the same lease under that other subject is not seen. And the chain says that the lease never became active, not that the provider ran nothing. `observe` prints that it read one subject only.
- `PROVIDER_STATEMENT` and `PROVIDER_FAULT` stay not verified. They are the provider's own words: the chain has no fact behind them, and a reader must not make one up.
- `ABANDONED` says that the lease did not start in time. It does not say whose fault that was.
- A lease that ended before version 45 reads `not-recorded` for good. An unstarted lease that ended before it reads `none`.

Upgrade. The exporter and `observe` go together: `observe` refuses an export of format 3.

Tests. The exporter gives each of the six reasons, refuses an unknown one, and finds the scheduling call without its record. `observe` passes an abandoned lease (as `never started`) and a governance ruling, and passes neither under another reason, without a reason, or with an end after the anchor. When the consumer's request is in the terminal block but the chain recorded another reason, the consumer is not named. A RUNNING entry or a notice for a lease that never started is `not verified`. An anchor and a head that disagree are refused.

## Amendment 9 — a REFUSED entry: why the Agent refused a lease before it started (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical decisions)

Status: Accepted, decided by the coordinator under the repository owner's delegation for technical decisions, 2026-12-24, after the security read. The Agent writes the entry at its final refusals (Wiring below).

Context. A lease the Agent refuses before it starts has no RUNNING entry, so the tenant sees only "not attested". The tenant needs to know the reason, and the reason must come from the Agent's signed log, not from the chain.

Rules.

1. **A new entry, `REFUSED`, layout 2.** Its payload is `{"layout":2,"reason":CODE,"state":"REFUSED"}`, keys sorted, nothing else. It is a notice, not a lifecycle entry, like `NOTICE` (Amendment 5). The reader lists it. When the log has no other lifecycle entry, the reading's state is `REFUSED`.
2. **A closed list of codes, each with a writer:** `IMAGE_TOO_LARGE` (an image the Agent can never accept, CP28 (c)) and `OTHER` (the start limit passed). Both are the provider's own claim: it chooses its own size limit and its own start limit, so a reader shows them as what the provider says. A code outside the list is not a canonical entry and the reader refuses it. Later additions, each added only with the final refusal that writes it: `LAYERS_OFF`, `IMAGE_REFUSED` (a digest or signature mismatch the Agent found itself), `NO_ROOM` (the image can never fit above the disk floor, final room refusal only), `DATABASE_REFUSED`, `SECRET_REFUSED`.
3. **Only a final refusal is written, once per lease.** `IMAGE_TOO_LARGE` only for an image the Agent can never accept; `OTHER` only for the start limit. A counted end (a slow pull, a stall, an abandoned pull) is one try of ten and writes nothing.
4. **Nothing else goes in the entry.** No path, host name, size, Docker text or operating-system text.
5. **The reader.** A refused lease with no RUNNING entry reads as refused, with the code and its text, and as the provider's word: "the provider says that it refused the lease". When the chain shows that the lease was activated, the reader adds "but the chain says that the lease started". A refused lease that the chain says ended before its start is complete: no STOP is expected for it. `REFUSED` and `RUNNING` for the same lease is never verified. A log that cannot be read gives no reason at all, and the reader says that; it never says "not refused".
6. **A refused lease is refused for good on that Agent.** A delivery of the same lease, now or after a restart, gets a final answer (`GaveUpRefusal`) before anything is reserved or started, on both deploy paths. The Control Plane then stops asking.
7. **Writing is never blocking.** The Agent records the entry through the same non-blocking path as `NOTICE`. If the queue is full or the entry cannot be encoded, the refusal still goes to the tenant as before and the entry is logged as not recorded.
8. **Upgrade order.** Readers and Control Planes first, then Agents. The reader is strict (Amendment 3), so a reader that predates this amendment refuses the whole log when it meets a `REFUSED` entry. That is a known, accepted cost: there is no public network yet. An Agent is never told to wait for a Control Plane that has not been updated: its refusal entries are sent the same way a `NOTICE` is, and a failure there does not stop the entries after it.

Where a hole stays. A refusal whose entry was not recorded (queue full, or the Agent stopped first) reads as "no reason available". It does not prove that no refusal happened.

Crash handling (the write side). The refusal is stored with the lease's workload record in one transaction: the workload is marked Failed, the lease is marked as refused (once per lease, durable), and the entry is queued as a pending attestation: an unsigned job, signed when it is processed with the key in force, so a key rotation signs it again. The pending entry is removed when the Control Plane accepts it, and it is sent again after a restart if it was not. So: a crash before the transaction writes nothing, and the next refusal writes once; a crash after it sends the entry on restart; a retried delivery for the same lease writes nothing more. A crash after the Control Plane accepted the entry but before the pending entry was removed sends the entry a second time. The reader keeps the first REFUSED entry, so the reading does not change.

Wiring. The executor calls the refusal transaction at its final pull refusals (the same point that gives up the lease, CP29). The emitter queues the unsigned job, and once it is durable, sends it at once. The sink is set once, after the emitter exists. With no sink, or when the entry cannot be built, the lease is failed as before and no entry is written.
