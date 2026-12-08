# ADR-040: Multiple Control Planes and decentralized scheduling relays

## Status

Proposed.

**Numbering note**, following the identical precedent ADR-036/037/038/039 each already established
for themselves. ADR-012 §6's gate table reserves this design as "ADR-017 — multi-Control-Plane and
relay protocol," unblocking #34. `040` is the actual next-free ADR number at the time this draft was
written — `git ls-tree origin/main docs/adr/` shows `039` as the highest existing number
(`docs/adr/039-replicated-off-chain-data-plane.md`), and no open PR or unmerged remote branch
claims `040` (checked via `gh pr list --search "040 OR multi-control-plane" --state all` and
`git branch -r`) — not `017`, for the identical reason every prior gate ADR in this sequence has
landed under a different number than its ADR-012 reservation: ADR-012 §6's own "Consequences"
policy is *"an unplanned ADR always takes the next integer... the next accepted ADR of any kind
(gate or not) takes the next integer regardless of what this table says."* This document fulfills
the ADR-017 gate's obligation in full: it settles exactly the list ADR-012 §6 names — leader/
leaderless rules (Decision §1), idempotency (§6), peer admission (§4), and how an Agent refuses an
unauthenticated relay (§5). Every reference below to "the ADR-017 gate" means *this* document;
every reference to "ADR-017" by number, if it ever appears elsewhere (including in `ROADMAP.md`'s
v3.0 table and ADR-027 §1's deferral note), means whatever ADR-012's table's *reservation* pointed
at, not a document that exists. The final number is attributed at acceptance, per that policy; if
an unplanned ADR claims `040` before this one is accepted, this document relocates individually,
per ADR-012 §6's second-correction policy ("only that one gate moves... one at a time," no further
cascading).

## Context

Issue #34 (milestone v3.0 — Decentralized Control Plane and Data) asks to:

> "Remove the single Control Plane assumption through independently operated replicas and a
> protocol for scheduling, Agent commands, and event propagation."

with six acceptance criteria, quoted verbatim because every Decision section below is mapped to one
of them: (1) "provider/user can use multiple authenticated endpoints or a peer relay"; (2) "no
duplicate leases, deployments, stops, rewards, or reservations under concurrent replicas";
(3) "deterministic idempotency, leader/failover or leaderless rules, bounded retries, and finality
gates"; (4) "peer discovery, admission, rate limits, abuse resistance, and upgrade compatibility";
(5) "Agent never trusts an unauthenticated relay and never talks directly to chain in the MVP
compatibility mode"; (6) "partition, Byzantine relay, replay, failover, and recovery E2E tests."

ADR-012 §5 places #34 in Stage 1 ("decentralize authority"): "Remove the single-operator
assumption from state, scheduling, identity, and economics, while the data plane stays as it is."
ADR-012 §2's vocabulary table already defines the term this ADR is about: *"Control Plane replica —
One independently operated instance of the Go Control Plane. Today there is exactly one and it is
trusted; #34 makes replicas plural."* And §7's rollback rule states the constraint this ADR must
live inside: *"Stage 1 keeps PostgreSQL authoritative until #33's SLOs are met."*

### What actually assumes a single Control Plane today, read directly from source

- **One process, one instance, by construction.** `control-plane/cmd/controlplane/main.go` reads a
  single `DATABASE_URL` (`main.go:60-63`), applies migrations at startup (`main.go:74`), loads one
  bridge signer from `SUBSTRATE_SIGNER_KEY_FILE` (`main.go:114-121`), binds one gRPC listener
  (`main.go:123-127`), and starts exactly one orchestrator worker (`main.go:239,272`).
  `deployments/docker-compose.yml` runs one `control-plane` service holding the single bridge key
  (`SUBSTRATE_SIGNER_KEY_FILE: /run/openinfra-tls/bridge-key.pem`) and one shared `DATABASE_URL`;
  every Provider Agent is configured with exactly one endpoint (`OPENINFRA_CONTROL_PLANE_ENDPOINT:
  https://control-plane:50051`). There is no replica-count knob, no peer configuration, and no
  per-instance identity anywhere in the startup path.
- **One bridge account holds every root origin.** Per ADR-029's Context (re-confirmed against
  `control-plane/internal/blockchainbridge/registrar.go`): every value-bearing and lifecycle
  extrinsic is submitted by one account — `register_provider_for` and `set_status` under
  `EnsureRoot` (ADR-009's `RegistrationOrigin`), `create_lease` signed directly by the bridge
  account as `consumer` (`registrar.go:241-250`, inside `EnsureLeaseActive`, `registrar.go:199-200`),
  and `update_lease_state` Sudo-wrapped (`registrar.go:251-256`, `sudoPalletIndex`/`sudoCallIndex`
  at `registrar.go:58-59`). ADR-009 is explicit that this is by design for the MVP: the Control
  Plane "exposes `ACTIVE` only after finalized storage or events confirm," and submission is
  idempotent. The single-ness is not an accident of deployment; it is the accepted authority model.
- **One CA, explicitly deferred to this gate.** ADR-027 §1 has the Control Plane operate a single
  CA whose key "never crosses a process boundary," and says so verbatim: *"A future
  multi-Control-Plane deployment (ADR-017, not yet written) may need to decide how a replicated CA
  works; this ADR is explicitly Stage-0/single-Control-Plane-scoped and says so rather than
  pre-designing for a component that doesn't exist yet."* Its Open questions repeat the deferral:
  "ADR-017... will need to reconcile with whatever this ADR ships, likely by designing how CA key
  material and issuance authority are shared or federated across replicas." This ADR discharges
  that debt (§4).

### What is already in place and must not be re-invented

- **Multi-process write coordination already exists — between workers, over Postgres.** The
  orchestrator worker is not hard-wired to a single process: `workerID` is a per-instance
  `uuid.NewString()` (`worker.go:192`), and `ClaimNext` (`workloadapi/postgres.go:212-231`) claims
  work with `FOR UPDATE SKIP LOCKED` plus a `worker_lease_until` fence — exactly one worker holds
  the lease to advance a given `workload_id` at any moment, and a crashed worker's lease expires
  for another to pick up. Every subsequent write is fenced on the exact `(version, worker_id,
  worker_lease_until)` the claimer observed (`MarkDeploying`/`MarkRunning`/`MarkStopped`/
  `MarkLeased`/`BeginScheduling`/`RetryLater`/`MarkFailed`, `postgres.go:233-265,298-307,396-419,
  432-443` — all `WHERE ... version=$N AND worker_id=$M AND worker_lease_until>now()`, loser gets
  `ErrConflict`, never a merged write), and `AssignLease` runs in a `pgx.Serializable` transaction
  so two racers for the same provider's last slot cannot both commit (`postgres.go:329-383`,
  `isSerializationFailure` at `:391-394`). **Nothing in this mechanism counts "workers" as "one per
  Control Plane"** — it is already inter-process-safe; what does not exist today is the second
  process, the second identity, and the second endpoint, not the coordination primitive. This is
  the load-bearing fact Decision §1/§2 build on.
- **The replicated, signed event log exists as an open implementation.** ADR-039 is Accepted, and
  its implementation is PR #203 (`feat/replicated-off-chain-data-plane`, OPEN and unmerged at the
  time of writing): migration `000024_event_log.sql` (the `event_log` / `event_log_rejections` /
  `event_log_witness_acks` tables, `UNIQUE(subject_type, subject_id, sequence)`, hash-chained
  `prev_event_hash`, generic 32-byte `signer_public_key`, optional `chain_anchor`), the
  `internal/eventlog` package, `cmd/eventwitness`, the evolved `EventEnvelope` message
  (fields 7-14 in `shared.proto`, including `ChainAnchor`), the `SubscribeEvents` export RPC with
  its `eventExportLimit = 10000` per-call bound, and `workloads.lease_block_hash` carrying the
  finalized block hash from `MarkLeased` forward onto every later event. ADR-039 §9 already names
  the seam this ADR falls into: *"When #34/ADR-017 eventually lands, a second Control Plane replica
  becomes, structurally, a second event-log writer — one that must itself follow this ADR's
  signing, sequencing, and anchoring discipline, plus whatever leader/idempotency rules ADR-017
  layers on top for reconciling two simultaneous writers."* This ADR is that layer.
- **The scheduling decision is already designed to be relayable by anyone.** ADR-038 (Accepted;
  implementation is #50's work, `pallet-scheduling` confirmed absent from `blockchain/pallets/` on
  `origin/main`) makes `schedule_workload` `ensure_signed` and **permissionless** — *"any account,
  not a privileged origin"* — with `ScheduledWorkloads: StorageMap<workload_id_hash, LeaseId>` as
  its idempotency key, so a second submission for the same hash "returns the existing `lease_id`
  (`Ok`, not `Error::AlreadyScheduled`)." Its §6 states the decentralization principle verbatim:
  the Control Plane "is no longer a *required* source of truth for 'who should run this workload' —
  it is one of arbitrarily many possible relayers of an *already-decided* fact." Issue #34's title
  word "scheduling relays" is that mechanism, pluralized.
- **The Agent already has the raw materials for multi-endpoint trust.** ADR-028's durable local
  state (`agent-core::local_state`, sled-backed) already makes `reserve_workload` idempotent: a
  retried request for the same `workload_id` with the same `spec_hash` returns
  `Reservation::Existing` rather than double-provisioning; a different `spec_hash` under the same
  id is rejected `WorkloadConflict`. ADR-027 §2/§3 already give the Agent a persisted leaf
  certificate with a 24h lifetime and a renewal path, and its §4 revocation interceptor already
  rejects a revoked identity "on the very next call." ADR-011 §2 already established the precedent
  that an Agent accepts a *second class of authenticated client* (Network Validators) gated by a
  pushed allowlist — "no separate validator PKI is needed for the MVP."

### What #34 therefore does NOT start from zero

Single-process startup, single ingress endpoints, single CA, single event-signing key, and single
scheduling relayer are the things that must become plural. The write-coordination primitive
(Postgres fencing), the propagation/verification substrate (ADR-039's event log, in PR #203), the
chain-arbitrated scheduling idempotency (ADR-038's permissionless extrinsic), and the Agent-side
idempotent reservation (ADR-028) all exist or are designed-and-accepted. This ADR's job is the
smallest coherent set of decisions that turns those into independently operated replicas without
contradicting ADR-012 §7's "Stage 1 keeps PostgreSQL authoritative" rule or smuggling in authority
decentralization that belongs to #36 (ADR-023's gate) or #33's SLO path.

## Decision

### 1. Leaderless — no elected leader, no leader election protocol

**Rejected: an elected leader** (one replica designated to originate scheduling and lifecycle
writes; the others standby). An election requires either (a) a coordination system to store/lease
the leadership token — etcd, a Raft group, any consensus-backed lock. That is "another database" in
everything but name, forbidden by `AGENTS.md`'s gated prohibition whose only accepted door is
ADR-039's (an additive table on the *existing* Postgres), and this ADR is not that door; or (b) an
on-chain election — a new pallet storing the current leader, with the governance question of who
may change it relocating the single-key trust problem rather than removing it (the exact concern
ADR-039's Open questions raise about on-chain event-log checkpoints). Neither option buys safety
here, for the concrete reason in (c).

**Chosen: leaderless.** Every replica runs the identical claim loop against the shared
authoritative store, and coordination is mediated by mechanisms that already exist:

- **Off-chain writes**: `ClaimNext`'s `FOR UPDATE SKIP LOCKED` + `worker_lease_until` + the
  `(version, worker_id, worker_lease_until)` fence on every `Mark*` (Context, above). Two replicas
  claiming the same workload at the same instant: one holds the lease, the other's claim skips the
  row. A replica that dies mid-transition: its lease expires, a peer re-claims. This *is* the
  failover protocol — it is the one already proven between worker processes, and issue #34's
  criterion (3) explicitly offers "leader/failover **or** leaderless rules" as the choice.
- **On-chain decisions**: the chain itself, via ADR-038's idempotency key and finality. A leader
  would only duplicate an arbitration the chain already performs identically for every possible
  relayer (§3).
- **Cross-subject ordering**: ADR-012 §4's existing rule, unchanged — *"the chain is the tiebreaker:
  off-chain replicas converge on the ordering implied by finalized chain events, never on wall-clock
  time."* A leader's wall-clock authority is precisely what that rule excludes.

**The cost of leaderless, stated honestly rather than minimized:** concurrent replicas can
duplicate *attempts* — two replicas may both attempt `AssignLease` for the same workload (Postgres
aborts the loser with `ErrConflict`, which the worker already retries promptly — `worker.go`'s
SCHEDULING case treats `ErrConflict` as "the ranking snapshot is now known-stale... Retry
promptly"), and two replicas may both relay the same `schedule_workload` (the chain accepts the
first, the second is an idempotent no-op returning the existing `lease_id` — ADR-038 §2). Both
costs are bounded, both are the *same costs the current single-CP multi-worker design already
pays* (the worker loop is already concurrent-safe by construction), and neither can produce a
duplicate lease, deployment, or reservation — which is criterion (2), enforced by §6's idempotency
stack and the Threat model's double-deployment analysis, not by the absence of races.

### 2. Write coordination: replicas share the authoritative PostgreSQL — Phase 1, by roadmap mandate

All replicas of one deployment connect to the **same authoritative PostgreSQL** (today's single
instance; `AGENTS.md`'s "PostgreSQL is authoritative off-chain, Redis contains only reconstructible
state" unchanged), and each runs the full `main.go` component set (orchestrator worker,
provider-join service, reconcilers) as an independent process. Redis may be shared or per-replica —
it holds no authority under any configuration (heartbeat liveness, the revocation set, and rate
limiter state are all reconstructible per `AGENTS.md`).

This is not a shortcut; it is the only option consistent with the accepted roadmap, stated here so
the judgment is visible rather than buried:

- ADR-012 §7, verbatim: *"Stage 1 keeps PostgreSQL authoritative until #33's SLOs are met."* #34 is
  Stage 1. A design giving each replica its own database would make Stage 1 contradict §7 on its
  face.
- ADR-039 §11/§12 (Accepted): the single Postgres instance stays authoritative until §12's
  measurable SLOs (witness diversity, replay fidelity, recovery tests) are met — they are not met
  (PR #203 is unmerged), and ADR-039 explicitly refuses to date that deprecation.
- ADR-039 §10's own framing applies: the event log's authoritative copy lives "on the same (today,
  single) Control Plane instance that already runs Postgres." Replicas appending to that same log
  is the additive extension, not a new storage system.

**What this does and does not decentralize — the honest boundary.** Under a shared database,
"independently operated replicas" means: independent *ingress* (criterion 1: a tenant or Agent
reaches any replica; one replica's outage or censorship does not stop work from being accepted and
processed), independent *authorship* (every replica's lifecycle events and chain submissions are
signed by that replica's own key — §4 — so "who decided this" is attributable and non-repudiable),
independent *relaying* (§3: any replica can push a scheduling decision to the chain), and
*detectable* divergence (witnesses hold verified copies of every replica's signed output — ADR-039
§9). It does **not** make the stored state independent of its operator: whoever runs the shared
Postgres can still drop, reorder, or fabricate off-chain rows, exactly as they can today with the
single CP's database. What changes is that such an operator's actions are now *detectable* — every
replica's signed events, hash chains, and chain anchors are independently held by peers and
witnesses (ADR-039 §9's detection-not-prevention posture, which this ADR inherits unchanged for
this residual) — and the single *process* and single *endpoint* assumptions are gone, which is what
criterion (1) actually asks for. Storage independence remains #33's SLO path; when it lands, this
ADR's event-signing and idempotency design is forward-compatible with per-replica storage without
rework (ADR-039 §9: "#34 is a natural future *consumer* of the witness protocol"), because the
event log — not the row-shaped tables — is what peers exchange. A future move to per-replica
databases is a separate future ADR's decision, gated on ADR-039 §12's SLOs; this ADR does not make
it and does not pre-commit to it.

**Consequence for inter-replica traffic, stated plainly: Phase 1 requires no replica-to-replica
RPC at all.** Coordination flows through the shared database (writes, claims, the event log) and
the chain (scheduling idempotency, finality). "Event propagation" in #34's phrase is satisfied by
every replica appending to and reading the shared `event_log` plus the existing `SubscribeEvents`
export surface (PR #203) for external witnesses — propagation to *outsiders*, which is what makes
divergence falsifiable. A peer-to-peer sync RPC becomes necessary only in the future per-replica-
storage phase; designing it now would be surface area with no consumer, against this repo's
repeated "smallest coherent change" discipline.

### 3. Decentralized scheduling relays — any replica (or account) relays; the chain decides

A **scheduling relay** is defined exactly as ADR-038 §2 defines it, pluralized: any account that
submits `schedule_workload` for a tenant's workload definition. The relay supplies *inputs* (the
bounded requirements/constraints); the runtime computes the *output* (which provider) as a pure
function of those inputs plus already-finalized state; no argument lets a caller name, bias toward,
or exclude a provider. Under this ADR:

- **Each replica relays under its own on-chain account** (§4's per-replica key), not the shared
  bridge account. `schedule_workload` is `ensure_signed` — no registration, no privilege, no new
  on-chain role — so every replica can relay from day one of ADR-038's implementation, and so can
  any tenant with their own key or any watchdog (ADR-038 §2's own enumerated list: "a second
  Control Plane replica (#34, still gated), a tenant with its own key... or any third-party
  watchdog could call this extrinsic and get the identical answer").
- **Concurrent relaying is safe by the chain's own construction**, not by off-chain cooperation:
  `ScheduledWorkloads[workload_id_hash]` makes the first finalized submission win and every later
  submission return the identical `lease_id` (ADR-038 §2); capacity is reserved atomically inside
  the same dispatch (§4 of that ADR), so two racing relays cannot both commit a provider's
  capacity. This is criterion (2)'s on-chain half: "no duplicate leases... under concurrent
  replicas" holds even if every off-chain fence in this repository were simultaneously bypassed,
  because the duplicate is rejected where it matters — in consensus state.
- **Relay is not authority.** A replica that relays a decision cannot alter it; a replica that
  refuses to relay cannot prevent any other replica or account from relaying the same workload
  (permissionless). Censorship-by-omission — the threat ADR-038's Threat model names — is
  mitigated structurally here for the first time: with N replicas plus any external relayer, a
  tenant's workload has N+ alternative paths to finalization. This ADR adds no new on-chain
  mechanism to achieve that; it is ADR-038's accepted design, operated plurally.
- **Sequencing, stated honestly.** `pallet-scheduling` does not exist on `origin/main` today
  (confirmed: `blockchain/pallets/` lists no `scheduling`); its implementation is #50's work under
  accepted ADR-038. Until it ships, the relay path is the existing bridge-signed `create_lease`
  (`registrar.go:199-265`), which remains single-account, and replica concurrency on the
  pre-lease path is governed by §2's Postgres fencing alone — which already satisfies criterion (2)
  for the shared-database deployment this ADR describes. #34's relay criteria are *fully*
  satisfied only once #50 ships; this ADR specifies the protocol now so the two implementations
  compose, and names the dependency rather than hiding it behind "eventually."

**The authority drift this ADR removes, step by step** (what #34's title promises, itemized):

| Authority | Today's holder | Holder after this ADR | Remaining gate for further drift |
|---|---|---|---|
| Ingress for tenant submissions and Agent registration | One CP process, one endpoint (`main.go:123-127`; compose's single service) | Any replica's authenticated endpoint (criterion 1); Agent enrolls with N replicas (§5) | — (this ADR) |
| Scheduling decision origination on-chain | Bridge account, sole `create_lease` signer (ADR-029 Context) | Any replica/account relaying permissionless `schedule_workload`; chain computes the provider | #50's implementation of ADR-038 |
| Lifecycle-event authorship | One bridge signing key (ADR-039 §3) | Each replica signs its own events with its own key, verified against the peer set (§4) | — (this ADR; schema already generic in PR #203) |
| mTLS issuance to Agents | One CA, one key (ADR-027 §1) | Per-replica CA; peer set distributes each replica's trust material (§4) | — (this ADR discharges ADR-027's deferral) |
| Provider registration (`EnsureRoot`) | Bridge account (ADR-009) | **Unchanged** — still one bridge credential | #36 / ADR-023 gate |
| Lease activation/completion origins (`Sudo`), reward origin | Bridge account (ADR-029 Context) | **Unchanged** for root-originated steps; `schedule_workload`'s atomic activation removes the need for replicas to touch `Sudo` once #50 ships (ADR-038 §7) | #36 / ADR-023 gate |
| Off-chain state authority | One Postgres instance | **Unchanged** — shared authoritative Postgres (§2) | #33's SLO path (ADR-039 §12) |
| Agent trust in command sources | One CP identity | N enrolled replica identities; unauthenticated relays refused (§5) | — (this ADR) |

The two "Unchanged" rows are the deliberate scope line: #34 decentralizes the *Control Plane*
(orchestration, ingress, relaying, authorship); it does not decentralize the *chain's root
authority* (registration, governance, root-originated lifecycle steps), which is #36's job under
ADR-023's gate. An ADR that quietly split the bridge key across replicas would be claiming #36's
decentralization for free — and would produce N sudo-key holders, which is worse than one, not
better.

### 4. Replica identity, peer admission, and the CA question ADR-027 deferred

**Per-replica identity, no shared secrets.** Every replica generates and holds, locally only:

- a long-term **Ed25519 signing key** — the same key type the whole codebase already standardizes
  on (`registrar.go:384`'s "Substrate signer key must use Ed25519"; `agent-core::identity`;
  ADR-039 §3). It serves double duty as the replica's on-chain account for relaying `schedule_workload`
  (`ensure_signed` accepts any funded account — no registration ceremony needed) and as its
  `event_log` signer (`signer_public_key` is already a generic 32-byte column in PR #203's schema,
  explicitly documented as "either a registered provider's identity key... or the Control Plane's
  own bridge-account key" — a per-replica key fits the column with no schema change);
- its own **mTLS server identity and its own CA** for the enrollment path it serves (§5).

The bridge account's credential is **not** distributed to replicas and is **not** split: in
Phase 1's trust domain (§2 — the operator of the shared Postgres is the same party that must hold
the bridge key, since root-originated steps remain bridge-only per the table above), the bridge
credential stays exactly where it is today. A replica's independence comes from its own key, never
from a share of anyone else's.

**Peer admission: operator-configured peer set, not dynamic discovery.** A deployment's peer set
is an explicit, operator-distributed configuration — per replica: `{replica_id, signing public key,
mTLS server name, CA certificate/trust material}` — distributed out-of-band (the established
convention for trust-anchor configuration in this codebase: `FRONTEND_RELEASE_PUBLIC_KEY`'s
"no safe fallback value for a trust anchor" env-var posture, `main.go:528-562`;
`WIREGUARD_INTERFACE`'s opt-in-presence convention, `main.go:247`). This discharges criterion (4)'s
"peer discovery, admission" for Stage 1 in the only way consistent with the roadmap: **discovery**
is a configured endpoint list (dynamic, DHT-based peer discovery is #56, Stage 3, ADR-020's gate —
this ADR does not touch it); **admission** is the operator adding a peer's identity to every peer's
configuration, with no self-advertising path (a process that presents an unconfigured identity is
not admitted — §5's refusal rule applies to replicas exactly as to Agents). No stake, no Sybil
bond, no on-chain registry for replicas: replicas are admitted by configuration, not by economics —
they are not a public-facing scored set the way Network Validators are (ADR-011 §1's bonded
registration solves a different problem: scoring strangers). The residual this leaves — peer-set
distribution is itself a bootstrap-centralized, operator-trusted act — is named under ADR-012 §2's
"Bootstrap centralization" warning in the Threat model, not papered over.

**The CA decision ADR-027 §1 explicitly deferred: per-replica CAs, federated by the peer set.**
ADR-027 §1's rule is that the CA private key "never crosses a process boundary" — so a *shared* CA
key mounted into N replica processes would violate that rule's own reasoning and recreate the
single-shared-secret problem this ADR exists to remove. Each replica therefore operates its own CA
for the leaf certificates it issues to the Agents that enrolled with it (ADR-027 §2's enrollment
and §3's renewal machinery, unchanged per replica), and the peer set carries each replica's CA
trust material so peers and Agents can verify "this server is replica X" without trusting any
other replica's CA. This is the "federated" branch of ADR-027's Open question ("how CA key material
and issuance authority are shared **or federated** across replicas"), chosen over sharing because
sharing is forbidden by ADR-027 §1's own key-handling rule. An Agent that enrolls with replica A
trusts replica A's CA; whether it also trusts replica B's is a separate enrollment decision (§5),
never an implicit consequence of B being in A's peer set.

**Event-signature verification basis, extended honestly.** ADR-039 §3 verifies Control-Plane-signed
events against "the bridge account's already-known `Account()`." With per-replica signing keys, the
verification basis becomes the peer set: a witness or peer verifies a `WORKLOAD_LIFECYCLE` event's
`signer_public_key` against the set of replica keys the peer set publishes (plus the existing
provider-registry basis for provider-attested events, unchanged). No new on-chain state is
involved; the trust anchor moves from "one known account" to "a configured set of keys," which is
exactly the bootstrap-centralization residual named above.

### 5. Agent commands: multiple authenticated endpoints; an unauthenticated relay is refused at the door

Criterion (5) has two halves; this section answers the first, and the second is a reaffirmation of
a permanent rule this ADR does not touch.

**Multiple authenticated endpoints (criterion 1, Agent side).** An Agent may enroll with N
replicas: each `BeginJoin`/`CompleteJoin` ceremony (ADR-027 §2's challenge-response, unchanged per
replica) establishes a trust relationship with *that replica's* identity, persisted in the Agent's
durable local state alongside ADR-028's existing `LocalState` (the natural home — it already
survives restart and already holds the workload records these relationships govern). The Agent's
trusted set is therefore a set of replica identities, not one.

**Refusing an unauthenticated relay.** The refusal rule, stated as an enforcement point rather than
a hope: an Agent executes a `Deploy`/`Stop`/heartbeat-config command **only if** (a) the command
arrives over an mTLS session whose verified server identity is in the Agent's enrolled-replica set
(transport-level verification already exists — `mtls.rs`'s `ClientCertVerifier`; what is new is
that the accepted identity set is per-Agent and multi-entry, and that a server identity outside it
is refused even if its certificate chains to *some* CA the Agent happens to carry); (b) the command
targets a workload the Agent durably holds a reservation for, matching `workload_id`/`lease_id`/
`spec_hash` per ADR-028's existing idempotent `reserve_workload` (a command for a workload the
Agent never reserved, or a conflicting spec under a held id, is rejected — this is the existing
`WorkloadConflict` path, now load-bearing against cross-replica command confusion); and (c) for
chain-decided scheduling, the `lease_id` in the command matches the Agent's durable record — the
Agent still cannot and does not verify against the chain (it has no chain access; see below), but
it never has to: a relayed command that does not match its own durable reservation is rejected
without any chain knowledge.

So "the Agent never trusts an unauthenticated relay" decomposes into: transport refusal (no mTLS
identity in the enrolled set → handshake rejected, nothing to strip), application refusal (enrolled
identity but foreign workload → `WorkloadConflict`), and idempotent execution (enrolled identity,
known workload, replayed command → `Reservation::Existing`, never a second provision — ADR-028).
No new trust mechanism is invented; the three existing mechanisms are composed and given the
multi-identity shape. The ADR-011 §2 validator-allowlist push continues to work per replica,
unchanged (an Agent enrolled with replica A receives A's pushed allowlist; B's allowlist arrives
only if the Agent also enrolls with B).

**Removal bound, stated honestly rather than claimed instantaneous.** If a replica is removed from
a peer set (compromise, decommission), the bound on Agents' continued trust in it is its leaf
certificate's remaining lifetime — at most 24h under ADR-027 §3's renewal rule, since a removed
replica's CA stops renewing and its issued leaves expire on their published `NotAfter`. Peers
itself stop accepting its events/commands at config-reload time; Agents bound the residual. A
push-revocation channel to Agents (faster than expiry) is new surface this ADR deliberately does
not add; it is raised in Open questions because the 24h bound is a real, if bounded, window.

**MVP compatibility mode, reaffirmed.** "Never talks directly to chain" is `AGENTS.md`'s permanent
component boundary, gated by ADR-020 (#53/#56's mesh work), not by this ADR. Nothing here gives an
Agent a chain connection, a light client, or a read path to `pallet-scheduling`; the Agent's world
remains mTLS to authenticated Control Planes. ADR-038 §6's analysis applies unchanged: the Agent
cannot verify a scheduling decision in real time, and that gap's accepted answer is
post-hoc-auditable reproducibility (§6.2's `scheduling_block_hash` audit field, #50's work) plus
this ADR's per-replica attributable authorship — not Agent-side chain access smuggled in through
the back door of "relays."

### 6. Idempotency: every key already exists; this ADR adds none

Criterion (3)'s "deterministic idempotency" is satisfied by reuse, enumerated completely so the
absence of new keys is verifiable rather than asserted:

| Idempotency key | Mechanism | Where |
|---|---|---|
| `request_id` (+ full `request_hash`/definition/image comparison) | `CreateOrGet`'s `ON CONFLICT DO NOTHING` + stored-row comparison; a mismatched replay is `ErrConflict`, never a merged identity | `postgres.go:20-45` |
| `stop_request_id` | `RequestStop`'s `WHERE ... stop_request_id IS NULL` + `FOR UPDATE` | `postgres.go:113-157` |
| `(version, worker_id, worker_lease_until)` | Every `Mark*`/`RetryLater`/`BeginScheduling` fence | `postgres.go:233-265,298-307,396-443` |
| provider capacity headroom | `AssignLease`'s Serializable transaction; loser aborts, retries | `postgres.go:329-383` |
| `workload_id_hash` | `ScheduledWorkloads` map; second `schedule_workload` returns the existing `lease_id` | ADR-038 §2 (on #50's implementation) |
| `lease_id` | `EnsureLeaseActive` returns the existing finalized lease when already `Active` (no-op re-submission, `registrar.go:229-231`); `EnsureLeaseCompleted` likewise idempotent | `registrar.go:199-235` ("Repeating the call for an already completed lease is a no-op" at `:113-115`) |
| `(subject_type, subject_id, sequence)` | `event_log`'s `UNIQUE` constraint; duplicate append rejected outright, never merged | ADR-039 §4; PR #203 migration |
| `(provider_id, workload_id, sequence)` | `metering_evidence`'s `UNIQUE` + cursor lock | ADR-029 §6; migration `000016` |
| `workload_id` + `spec_hash` | Agent-side `reserve_workload`: `Existing` on identical retry, `WorkloadConflict` on mismatch | ADR-028 |

A replica — or a relayer, or an Agent — never mints a new key. Every concurrent-replica collision
mode in criterion (2) lands on one of the rows above, which reject or converge; none requires
coordination between replicas to do so. **Rewards** (criterion 2's fifth noun) need no row: reward
accrual is a root-originated on-chain call today (ADR-029 Context: `RewardOrigin` is `EnsureRoot`,
held by the single bridge account), so concurrent replicas cannot double-accrue — the same single
writer that produces the registration-authority residual (§3's table) produces this guarantee for
free, and #36 will revisit it when it revises the origins.

### 7. Finality gates and bounded retries — unchanged rules, made replica-safe

**Finality gates** (criterion 3): every existing gate stands verbatim — `AGENTS.md`'s "never report
`RUNNING`, a successful deployment... before receiving authoritative confirmation";
`EnsureLeaseActive`/`EnsureLeaseCompleted` "return only after the exact lease is [Active/Completed]
in finalized storage" (`registrar.go:113-115,199-200`); `MarkRunning` only after the Agent's own
confirmation (`worker.go`'s DEPLOYING → `DeployAndConfirm` → `MarkRunning` path). One rule is made
explicit for the multi-replica world, and it is already structural in PR #203 rather than new: a
replica appends a lifecycle event whose `chain_anchor` references a finalized fact **only** —
the anchor block hash is read from the `FinalizedLease` returned at `MarkLeased` and carried
forward via `workloads.lease_block_hash` (PR #203's migration comment: computed once, "read back
from this column by every subsequent Mark* call rather than re-derived"), so an event can never
anchor to a block no chain node has finalized. A replica that cannot reach the chain does not get
to report past the gate: it retries within its bounded policy or quarantines, exactly as today's
single CP does when the RPC is down (`worker.go`'s `LEASE_NOT_FINALIZED` retry path).

**Bounded retries** (criterion 3): the existing budgets are unchanged and are the only retry
policy in the system — `RetryPolicy{MaxAttempts: 10, BaseBackoff: 5s, MaxBackoff: 10m}`
(`worker.go:169-171`, cumulative-per-lifecycle per its own doc comment), the tip-bump policy
(`maxTipBumpAttempts = 3`, `registrar.go:91`), and the `providerjoin.Reconciler`'s identical
5s→10min shape. Multi-replica operation adds no new unbounded loop: claim loops are tick-driven
(`worker.go:240-251`), a lost race surfaces as `ErrConflict` and re-enters the same bounded policy,
and a peer-set misconfiguration fails closed at admission (§4) rather than retrying forever. Any
new retry surface a future phase adds (e.g. per-replica-storage sync) must mirror this shape —
the codebase's own repeated convention (`worker.go:143-149`'s doc comment naming
`providerjoin.ReconcilerConfig` as the deliberate model) — not invent a second retry discipline.

### 8. Data classification under ADR-012 §3 — what this ADR moves, and what it refuses to move

| Data | ADR-012 §3 class | Placement under this ADR |
|---|---|---|
| Replica signing keys, per-replica CA keys, bridge key | Private keys — "Local-only — **never** replicated, never escrowed" | Unchanged rule, per replica: each key lives only in its own process's secret mount (ADR-027 §5's handling convention, applied N times). The peer set carries **public halves only**. |
| Peer set / replica public identities | Node identity class (public), but off-chain | Operator-distributed configuration (§4); replicas' on-chain AccountIds become publicly visible only as extrinsic signers of their own relayed calls — public by the nature of chain history, nothing new published. |
| Event-log entries | Replicated class | Operational metadata plaintext; any genuinely tenant-private field uses ADR-039 §7's envelope-encryption mechanism (structural in PR #203, no real caller yet — the same honest status this ADR inherits). The one-way rule holds: nothing tenant-private in plaintext ever enters the log any replica or witness can read. |
| Workload metadata | ADR-012 §3's "Encrypted + replicated; commitment hash on-chain" target | Unchanged from ADR-039 §7's honest starting point: CP-readable plaintext scheduling fields today, encrypted where genuinely tenant-private once a real such field exists. This ADR replicates the *signing and verification* of these records across replicas; it does not change their confidentiality posture in either direction. |
| Deploy/Stop commands | Off-chain, tenant-scoped | Unchanged: mTLS in transit, no chain crossing, no new on-chain field from this ADR (`scheduling_block_hash` is ADR-038 §6.2's, #50's work). |
| Secrets | "Never on-chain, never content-addressed, never in a shared replica in plaintext" | Unchanged, and reinforced: a replicated event log makes the prohibition operational — anything written to it must be assumed permanently retrievable by every witness, so §8's rule (ADR-039 §7's reasoning) applies to replicas exactly as it does on-chain. |

**This ADR proposes no new on-chain state, no new pallet, and no new extrinsic.** Relaying
`schedule_workload` adds no storage beyond what ADR-038 already specifies (#50 implements); peer
sets and replica identities are off-chain configuration; the event log's schema is PR #203's,
unchanged. The minimal on-chain footprint is the point: Stage 1 removes operator centralization
from the Control Plane, and the chain's role here is the arbiter it already agreed to be.

### 9. Rollback (ADR-012 §7) — single-CP remains the default, the predecessor stays operable

Per §7's rule that "every stage must keep its predecessor operable for one release" and this
repo's established presence-as-flag convention (`CA_KEY_FILE`'s presence is the ADR-027 flag,
`main.go:130-154`; `WIREGUARD_INTERFACE`'s presence is the overlay flag, `main.go:247`):

- **Multi-replica mode is opt-in and config-gated.** A Control Plane process starts as a replica
  only when given its replica identity configuration (`OPENINFRA_REPLICA_ID` +
  `OPENINFRA_REPLICA_SIGNING_KEY_FILE` + `OPENINFRA_PEER_SET` + its CA material, named per this
  repo's env-var conventions). With that configuration absent, the process behaves *exactly* as
  today's single CP — same startup path, same bridge-key-only signing, no peer-set logic executed
  — and the entire existing test suite must pass unmodified (ADR-039 §11's test-6 pattern:
  rollback verified by the unchanged suite, not by assertion).
- **The single-CP deployment is a supported configuration for at least one release after any
  multi-replica feature ships**, not a deprecated one: no migration forces a deployment to adopt
  replicas, and a deployment that runs one replica with peer-set configuration present is
  functionally today's system (the peer set is then just... itself).
- **Chain side**: the on-chain scheduling path's kill switch is ADR-038 §8's already-accepted
  two-flag mechanism (`OnChainSchedulingEnabled` governed boolean + per-replica env opt-out) —
  this ADR adds no second kill switch for it; a relay replica falling back to the off-chain
  `rank.go` path uses the same flags ADR-038 §8 defines.
- **Removing a replica**: drop it from every peer's peer set and let its leaf certificates expire
  (§5's honest bound). Removing a *tenant-facing* endpoint is a DNS/LB configuration act, not a
  protocol act — replicas are stateless with respect to ingress precisely because §2 put all state
  in the shared store.

## Threat model

Enumerated concretely, per this codebase's established convention (ADR-029 §9, ADR-038 Threat
model, ADR-039 Threat model), not gestured at:

- **Crash faults of a replica.** Handled by mechanisms that already exist and are already tested
  at the worker level: its claimed workloads' `worker_lease_until` expires, peers re-claim; its
  in-flight chain submissions are reconciled by the idempotent `Ensure*` no-ops
  (`registrar.go:229-231`'s already-Active path) and by `providerjoin.Reconciler`'s existing
  restart-reconciliation role. No new crash-recovery protocol is invented.
- **Byzantine replica — fabricating, reordering, or omitting its own events.** Authorship is
  attributable (its own Ed25519 key, §4): it cannot sign as another replica, cannot forge a
  provider's events (provider-registry verification, unchanged), and cannot retroactively edit a
  hash-chained subject without breaking the chain every witness holds (ADR-039 §2/§6). Omission
  (a replica refusing to relay or to append) is an availability choice, not a safety violation —
  other replicas and external relayers proceed. Fabrication *against* the chain is bounded by
  finality: a `chain_anchor` that does not match a real finalized fact is quarantined
  (`event_log_rejections`, PR #203). **Detection, not prevention, is the honest posture** — a
  Byzantine replica sharing the authoritative Postgres can still corrupt row-shaped tables
  directly; that residual is §2's named shared-database boundary and ADR-039 §9's detection
  guarantee, inherited unchanged, not solved by this ADR.
- **Double-deployment — two replicas dispatching the same workload.** Three independent layers,
  any one of which suffices: (a) off-chain, the Postgres fence — one `worker_id` holds a workload
  at a time, every transition fenced on the observed `(version, worker_id, lease)`, so a replica
  whose claim expired cannot `MarkRunning` what a peer now owns (`postgres.go:243-255`'s
  `worker_lease_until>now()` clause); (b) on-chain, `workload_id_hash` idempotency — one lease per
  workload, ever (§3; ADR-038 §2), and `pallet-lease`'s strict transition table chain-orders any
  state movement; (c) at the Agent, `reserve_workload`'s idempotent reservation — an identical
  replay returns `Existing`, a conflicting spec returns `WorkloadConflict` (ADR-028), so even a
  successfully duplicated `DeployRequest` cannot double-provision. The existing
  `DeploymentReconciler` pre-dispatch status query (`worker.go`'s DEPLOYING case, `AttemptCount >
  0` path) additionally prevents a retry from stacking a second container where the first actually
  ran. **Named residual:** the overlay-attach window (crash between WireGuard `Attach` and
  `MarkRunning`, leaving a stale peer) exists today in the single CP and is amplified — not
  created — by replicas; closing it is fencing/liveness work whose follow-up ADR #62 needs
  (ADR-038 §9), not something this ADR pretends to solve.
- **Divergence of views between replicas.** Each replica's authoritative output is its signed,
  hash-chained, chain-anchored event stream; divergence is a falsifiable, reproducible claim any
  peer or witness can make by comparing verified copies (ADR-038 §6's framing, applied between
  replicas instead of between CP and auditor). Ordering converges on finalized chain facts, never
  wall clock (ADR-012 §4). A replica holding a gap-free verified run has cryptographic assurance
  of completeness, not merely of validity (ADR-039 §2).
- **Malicious replica attempting censorship.** It cannot prevent any other replica's or any
  external account's `schedule_workload` relay (permissionless, §3) — the structural mitigation
  ADR-038's Threat model wanted and could not have before replicas existed. It cannot forge
  another replica's attribution. It *can* censor its own ingress (refuse tenant submissions) —
  tenants mitigate by using another endpoint (criterion 1's point), and witnesses detect the
  resulting divergence in what the log claims vs. what tenants submitted.
- **Replica key/identity compromise.** Blast radius is one replica: its events are attributable to
  it (so its fabrications are detectable, above), its enrollments expire with its 24h leaves
  (ADR-027 §3), and peer-set removal bounds its continued acceptance (§4/§5/§9). No shared secret
  means no compromise propagates — the direct contrast with sharing one bridge or CA key across
  replicas, which §4 rejects for exactly this reason. A compromised replica holding the *bridge*
  credential is the §3-table residual (registration authority), unchanged by this ADR and bounded
  by #36's eventual governance work.
- **Replay between replicas.** Every replay surface has an existing key (§6's table): duplicate
  event appends die on `UNIQUE(subject_type, subject_id, sequence)`; duplicate scheduling relays
  converge on one `lease_id`; replayed `Deploy`/`Stop` hits the Agent's idempotent reservation;
  replayed `EnsureLease*` is a no-op on finalized state; and a command replayed over a *different*
  replica's session is refused unless that replica is enrolled for that Agent (§5) — the mTLS
  session identity is part of what makes replay cross-replica meaningless rather than dangerous.
- **Peer flooding / abuse (criterion 4's "rate limits, abuse resistance").** Peer-set admission
  fails closed (§4); the export surface is bounded per call (`eventExportLimit = 10000`, PR #203)
  and per-tenant rate limiting already exists in the Redis-limiter shape (`main.go:160-162`) and
  extends to peer-facing surfaces by the same interceptor pattern ADR-027 §4 built for revocation
  checks. A peer that floods gets bounded, logged rejection — `event_log_rejections`-style
  quarantine rather than silent drop, per ADR-039 §6's discipline.
- **Shared-database operator.** The residual §2 names: the Postgres operator can corrupt row-shaped
  state directly. Detectable via witnesses holding independently verified copies of every
  replica's signed output (ADR-039 §9); not prevented; removed only by #33's SLO path. Stated
  here so the Threat model does not overclaim what replica-plurality buys.
- **Peer-set bootstrap centralization.** The peer set is operator-distributed configuration (§4);
  whoever controls that distribution controls who may be a replica. This is ADR-012 §2's
  "Bootstrap centralization" warning applied to this stage's own trust act, named rather than
  hidden — the same category as today's "the operator decides who runs the single CP."
- **Operator-level collusion / Sybil.** Inherited unchanged from ADR-012 §2's accepted gap: N
  replicas run by one human are N AccountIds, indistinguishable on-chain from N independent
  operators. Nothing here claims to solve it; #36/#60/#61's attestation work is its eventual home.
- **False divergence accusations by a peer or witness.** Inherited from ADR-039's Threat model: a
  divergence claim is only as credible as the cryptographic evidence (hash chain, signatures,
  anchors) accompanying it; a bare accusation carries no weight. A malicious peer spamming such
  claims is rate-limited like any other peer (§4).

## Tests required (mapping directly to issue #34's named acceptance criteria)

1. **Multiple authenticated endpoints (criterion 1).** An Agent enrolls with two replicas; either
   endpoint serves its heartbeat/renewal; a tenant submits the same workload through replica B's
   ingress that replica A never saw, and it is scheduled and processed. A command arrives from an
   mTLS identity that is validly certified but *not* in the Agent's enrolled set → refused at the
   transport/trust-set layer and logged, never executed.
2. **No duplicates under concurrent replicas (criterion 2).** Extend the existing worker test
   harness (`worker_test.go`'s recording-store contention shape) to K concurrent worker processes
   against one shared database with a shared backlog: every workload transitions exactly once;
   no workload is `MarkRunning` twice; no provider capacity is committed twice (concurrent
   `AssignLease` racers: exactly one commits, losers get `ErrConflict` and retry — the existing
   Serializable behavior asserted at replica scale). Two relayers submit `schedule_workload` for
   the same `workload_id_hash` concurrently: identical `lease_id` returned, `Committed` capacity
   reserved exactly once (ADR-038 test 3's pattern, run cross-replica). Concurrent `RequestStop`
   from two replicas: one `stop_request_id` wins, the other observes it (existing fence asserted
   cross-replica). Reward accrual: no duplicate on-chain accrual for one lease (single-writer
   bridge, asserted).
3. **Deterministic idempotency, leaderless rules, bounded retries, finality gates (criterion 3).**
   `CreateOrGet` replay returns the byte-identical workload; a mismatched replay is `ErrConflict`.
   Duplicate event append at an occupied sequence is rejected, not merged. `schedule_workload`
   idempotency per above. **Leaderless invariant**: two replicas with no coordination message
   between them both make progress (no test may introduce a quorum/leader wait — if one is needed,
   the design has regressed); failover via lease expiry: kill a replica mid-`DEPLOYING`, a peer
   re-claims after `worker_lease_until` and drives the workload to a terminal state. Bounded
   retries: `RetryPolicy` regression (attempts capped, backoff capped, `MarkFailed` terminal —
   existing suite, re-run unmodified under replica configuration). Finality: no `MarkRunning`
   without Agent confirmation (existing suite); an event whose `chain_anchor` references a
   non-existent or non-finalized lease is quarantined to `event_log_rejections`, never accepted
   (PR #203's verification path, asserted cross-replica).
4. **Peer discovery, admission, rate limits, abuse resistance, upgrade compatibility
   (criterion 4).** A process presenting an identity absent from the peer set is refused admission
   (mTLS layer and application-level identity check, both asserted). Peer-set addition/removal
   propagates by configuration with no protocol message; a removed replica's next command/event is
   rejected at every layer that consults the set. Flood test: a peer exceeding the export/rate
   limits is bounded-rejected, logged, and quarantined — never silently dropped. **Upgrade
   compatibility**: replicas running N and N-1 interoperate on the shared log and chain surfaces,
   or fail closed with an explicit, actionable error — the `specversion_drift_test.go` discipline
   (`registrar.go:55-56`'s version guards) extended to the event-log wire format per ADR-039
   Tests-required item 1's mixed-version case.
5. **Agent refuses unauthenticated relays; never talks to chain (criterion 5).** Deploy/Stop from
   an unenrolled identity → refused (test 1's mechanism, asserted on the command path specifically).
   Command for a workload the Agent never reserved → `WorkloadConflict`/refusal. Replayed command
   for a held workload → `Reservation::Existing`, one container. Regression boundary test: the
   Agent binary contains no chain client, no chain RPC endpoint configuration, and no code path to
   any pallet (the ADR-020 boundary re-asserted, not assumed).
6. **Partition, Byzantine relay, replay, failover, recovery E2E (criterion 6 — the issue's own
   named list, as cross-component tests in `tests/`).** *Partition*: a replica severed from the
   database resumes from its last verified per-subject sequence with no gap and no duplicate
   acceptance (ADR-039 test 2's shape, replica-side). *Byzantine relay*: a replica injecting
   fabricated events (bad signature, broken hash chain, fabricated `chain_anchor`) has every
   injection quarantined at every honest peer and at an independently-run witness (`cmd/eventwitness`),
   and the fabrication is publicly falsifiable from the retained evidence. *Replay*: a captured,
   correctly-signed event stream replayed against a fresh subject/sequence space is rejected by
   the uniqueness constraints at every layer that can see it. *Failover*: kill the primary replica
   mid-lifecycle under live tenant traffic; workloads reach terminal states via peer re-claims with
   bounded retries, and no tenant-visible duplicate occurs. *Recovery*: a replica restarted after
   total loss catches up from the latest verified snapshot (ADR-039 test 4's shape) within a
   bounded time, and its re-appended events verify against the existing hash chains.

## Out of scope

- **Decentralized identity and governance** — replacing `EnsureRoot`/`Sudo` (registration,
  status, lease-completion, reward origins), replica staking or economic penalties, governance of
  the runtime: #36, ADR-023's gate. §3's table names exactly which authorities this ADR leaves
  there and why splitting the bridge key across replicas is rejected rather than deferred-by-omission.
- **Dynamic peer discovery / DHT / P2P mesh**: #56 (Stage 3) and #53/#54/#55, ADR-020's gate.
  Stage 1's peer set is configuration (§4), full stop.
- **Direct Agent-to-chain access** of any kind, including a narrow read-only exception: ADR-020's
  gate; ADR-038 §6 already declined to smuggle one in, and this ADR does not reintroduce it
  through the relay vocabulary (§5).
- **Per-replica databases / any PostgreSQL deprecation**: #33's SLO path (ADR-039 §12) and a
  future ADR; §2 keeps the shared authoritative instance for this stage by roadmap mandate.
- **The on-chain scheduling implementation itself** (`pallet-scheduling`, #50): accepted under
  ADR-038, implemented separately; this ADR consumes its guarantees (§3) and does not re-specify
  them. #62's failure-detection/fencing/migration-retry scope (ADR-038 §9's follow-up ADR),
  including the overlay-attach residual named in the Threat model.
- **Sharding or paginating scheduling beyond `MaxSchedulableProviders`**: ADR-038 §3's deferral
  (#56 or its own mechanism), unchanged.
- **Replica-to-replica RPC surfaces**: Phase 1 has none (§2); a future per-replica-storage phase
  will need sync RPCs, and that design belongs to that phase's ADR, with full consumer analysis
  per `AGENTS.md` — not pre-built here as surface without a consumer.
- **Tenant on-chain identity**: ADR-029 §3/§12's required future work, unchanged; until it lands,
  workload-submission events remain CP-signed (`sequence=1` gap, ADR-039 §5) and relay authorization
  rests on the existing bearer/user-auth surface (`main.go:155-172`).
- **A faster-than-certificate-expiry replica-removal channel to Agents**: raised in Open
  questions, deliberately not built (§5's honest 24h bound).

## Consequences

- **New per-replica configuration surface**: replica id, signing key file, peer set, per-replica CA
  material — environment/config following `FRONTEND_RELEASE_PUBLIC_KEY`/`WIREGUARD_INTERFACE`/
  `CA_KEY_FILE` conventions, with presence-as-flag gating (§9). No new database, no new storage
  engine: `AGENTS.md`'s "another database" prohibition is untouched by this ADR.
- **The Agent gains a multi-identity trust set**: enrolled-replica identities persisted in
  `agent-core`'s local state, and trust-set enforcement on the command path — genuinely new code
  paths in `agent-cli`/`agent-core` needing the test coverage §5/Tests-required item 5 names
  (unenrolled identity refused, conflict refused, replay idempotent, removal bounded by expiry),
  the same "real new surface, honestly costed" shape ADR-027's Consequences section set.
- **ADR-039 §3's signing assumption is extended, deliberately**: "the Control Plane's existing
  bridge-account key" becomes "the authoring replica's own key, verified against the peer set."
  PR #203's `event_log.signer_public_key` column is already generic (its own migration comment
  anticipates multiple signer classes), so this is a verification-basis extension, not a schema
  change — but it *is* a change to an accepted ADR's §3 text in effect, flagged here so the
  acceptance of this document is also the acceptance of that extension.
- **ADR-027's deferred CA question is discharged** (§4: per-replica CAs, federated by the peer
  set), resolving both its §1 note and its "Multi-Control-Plane CA replication" open question in
  the direction its own key-handling rules force.
- **`deployments/docker-compose.yml` gains the ability to express N Control Plane services** —
  which is also how the dev stack will exercise Tests-required item 2's contention and item 6's
  E2E matrix, rather than those tests existing only in unit fakes.
- **`AGENTS.md`'s single-Control-Plane component boundary is lifted only for this mechanism**:
  replicas of the same Go Control Plane binary, sharing the authoritative Postgres, with per-replica
  identities and ADR-038's permissionless relaying. It does not authorize a broader class of new
  control-plane components (a separate CA *service*, a scheduler sidecar, a relay daemon), and any
  future proposal in that class needs its own review against this ADR's reasoning.
- **Residual centralizations, carried forward explicitly**: the shared-Postgres operator (§2),
  the bridge/`EnsureRoot` credential (#36's gate, §3's table), peer-set distribution (§4), and
  the Agent's 24h trust-removal bound (§5). Each is named in the Threat model; none is silently
  downgraded by this document's existence.
- **Implementation sequencing implied, not decided here**: PR #203 (event log) should land before
  or with the first multi-replica deployment, because per-replica attributable authorship is
  meaningless without the log to attribute *through* — but this ADR does not block on it: the
  Postgres-fencing guarantees (§1/§2) hold for a shared-database multi-replica deployment even
  before the log exists, exactly as they hold for today's multi-worker deployments.

## Open questions for the accepting reviewer

- **Is shared-Postgres Phase 1 (§2) an acceptable reading of "independently operated replicas" for
  Stage 1?** This ADR judged it the only option consistent with ADR-012 §7's verbatim "Stage 1
  keeps PostgreSQL authoritative until #33's SLOs are met" and ADR-039 §11/§12 — but #34's own
  words say "independently operated," and a reviewer who reads that as demanding storage
  independence from day one would be choosing a different (and, per the two accepted ADRs,
  currently inconsistent) design. The judgment call is visible here rather than buried: ingress,
  authorship, and relay decentralize now; storage decentralizes on #33's SLO path.
- **Is leaderless (§1) the right call over an elected leader for the relay path specifically** —
  i.e. is duplicate-relay fee waste (bounded, idempotent, second call a cheap no-op) acceptable
  versus a leader's single-submission discipline? This ADR judged the chain's idempotency a
  sufficient arbiter and a leader an unpriced new trust point; the reviewer may weigh chain-fee
  waste differently under real load.
- **Is per-replica CA (§4) the right discharge of ADR-027's deferral**, versus a federation
  mechanism with a shared root (one root key, per-replica intermediate issuance)? This ADR chose
  per-replica CAs because ADR-027 §1's "CA key never crosses a process boundary" rule forbids the
  shared-key variant and no shared-*root* design exists in this codebase to borrow — but a
  shared-root federation would reduce the peer set's trust-material burden at the cost of a new
  shared secret, and the reviewer may prefer to design that instead.
- **Is it acceptable that registration/lease-completion/reward authority does NOT decentralize
  here (§3's table)** — i.e. that a "multiple Control Planes" Stage 1 still has one
  root-equivalent credential, held by the shared-database operator, until #36? The alternative —
  splitting the bridge key — was judged worse-than-one-sudo-key (N sudo holders with identical
  power, no attribution gain), but the reviewer may see a narrower bridge-role split (e.g. a
  dedicated completion-only key) worth specifying now.
- **Is the 24h certificate-expiry bound on replica removal (§5/§9) acceptable**, or does the
  reviewer want a push-revocation channel to Agents (new surface, faster bound) specified as part
  of this ADR's implementation rather than deferred?
- **Should replica admission carry any economic signal** — even a minimal bond or a paid account
  requirement — as a Sybil deterrent for peer-set membership, or is operator-distributed
  configuration sufficient for Stage 1 (§4 judged it sufficient: replicas are not a public-facing
  scored set the way validators are)? Related: should relaying `schedule_workload` carry any
  incentive/reward for third-party relayers (ADR-038 defers all economics), or is fee-paying
  relaying sufficient?

## Verification

Checked against source before writing, every file named below read in full unless noted:
`gh issue view 34 --repo flo2517/openinfra` (full body — all six acceptance criteria quoted and
mapped to a Decision section or Test above; milestone v3.0 — Decentralized Control Plane and Data;
labels and zero comments confirmed); `AGENTS.md` (permanent prohibitions, frozen architecture,
ADR-gate framing, in full); `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md` (full
file — §2's "Control Plane replica" vocabulary row and CP-replica threat row, §3's data
classification table, §4's finality/conflict-resolution/replay-protection rules this ADR follows
literally, §5's Stage 1 membership of #34, §6's exact "ADR-017 — multi-Control-Plane and relay
protocol... Must settle: leader/leaderless rules, idempotency, peer admission, and how an Agent
refuses an unauthenticated relay" row, §7's "Stage 1 keeps PostgreSQL authoritative until #33's
SLOs are met" rollback rule, and both renumbering-policy "Consequences" entries this document's
numbering note follows); `docs/adr/039-replicated-off-chain-data-plane.md` (full file — §1's CRDT
rejection quoting #34's own "no duplicate leases... leader/failover or leaderless rules" text, §3's
signing-key basis §4 of this ADR extends, §4's uniqueness/idempotence discipline, §5's anchoring
and pre-lease gap, §6's quarantine discipline, §9's "second event-log writer" seam this ADR falls
into and its #34-decoupling, §10's export surface, §11's dual-write additive rollout, §12's
unmet-SLO status); `docs/adr/038-on-chain-workload-orchestration.md` (full file — §2's
permissionless `schedule_workload` and `ScheduledWorkloads` idempotency, §3's bounded-scan and
`MaxSchedulableProviders` deferrals, §6's "one of arbitrarily many possible relayers" principle
and the Agent-trust analysis §5 reaffirms, §7's worker-state-machine changes, §8's two-flag
rollback this ADR reuses rather than duplicating, §9's #62 scope boundary); `docs/adr/
027-mtls-pki-enrollment-rotation-revocation.md` (full file — §1's single-CA decision and its
verbatim multi-Control-Plane deferral this ADR discharges, §2's enrollment challenge-response and
bootstrap trust class, §3's 24h/50%/renewal mechanics §5's removal bound relies on, §4's
revocation-interceptor pattern, §5's key-material handling §4 of this ADR applies per replica,
and its "Multi-Control-Plane CA replication" open question); `docs/adr/011-network-validator-
protocol.md` (full file — §1's bonded self-service registration as the contrast case for replicas'
configuration-based admission, §2's "Agent accepts a second class of authenticated client" and
CP-pushed allowlist precedent §5 composes with); `docs/adr/009-control-plane-provider-registration
.md` (full file — `register_provider_for`'s `EnsureRoot`, the bridge's dedicated-operations-account
signing, "ACTIVE only after finalized storage," idempotent submission/reconciliation);
`docs/adr/029-metering-billing-escrow-settlement.md` (§§ Context, 9, 10 read in full via targeted
sections — the "every value-bearing extrinsic is submitted by one account, wrapped in Sudo" and
"every create_lease call is signed by the bridge account as consumer" findings §3's table restates,
`RewardOrigin`/`EnsureRoot` grounding §6's rewards analysis, §9's threat-model format, §10's
`EscrowPaused` precedent); `docs/adr/028-provider-agent-disconnected-mode.md` (Context and durable-
state sections — `agent-core::local_state`'s sled-backed `WorkloadRecord`, idempotent
`reserve_workload`/`Reservation::Existing`/`WorkloadConflict` semantics §5/§6 rely on);
`gh pr view 203` and `git ls-tree`/`git show` against `origin/feat/replicated-off-chain-data-plane`
(PR OPEN and unmerged at time of writing — `control-plane/migrations/000024_event_log.sql` read in
full: `event_log`/`event_log_rejections`/`event_log_witness_acks` shapes, the generic
`signer_public_key` column, `workloads.lease_block_hash`; `protocol/proto/openinfra/shared/v1/
shared.proto`'s evolved `EventEnvelope` fields 7-14 and `ChainAnchor`;
`control-plane/internal/providerjoin/subscribeevents.go`'s `eventExportLimit = 10000`;
`control-plane/cmd/eventwitness`'s existence) — that migration file was read, never modified, and
lives on another branch this ADR's worktree does not touch); `control-plane/cmd/controlplane/main.go`
(full file, 597 lines — single-instance startup, `CA_KEY_FILE` presence-as-flag convention,
`FRONTEND_RELEASE_PUBLIC_KEY` trust-anchor posture, rate-limiter wiring, single bridge signer);
`control-plane/internal/workloadapi/postgres.go` (full file, 477 lines — `ClaimNext`'s SKIP LOCKED
fence, `AssignLease`'s Serializable capacity check, every `Mark*`/`RetryLater`/`BeginScheduling`/
`MarkFailed` optimistic-concurrency WHERE clause, `CreateOrGet`/`RequestStop` idempotency keys);
`control-plane/internal/orchestrator/worker.go` (lines 1-560 read — per-process `workerID` UUID,
`claimDuration`, `RetryPolicy` defaults and cumulative-attempt semantics, `processOne`'s full state
machine including the SCHEDULING `ErrConflict`-retry comment, LEASE_PENDING's `EnsureLeaseActive`
finality wait, DEPLOYING's `DeploymentReconciler` pre-dispatch query, `retry`/`backoffFor`);
`control-plane/internal/blockchainbridge/registrar.go` (lines 1-120 and 199-265 and 375-395 read —
version-guard constants, `sudoPalletIndex`/`sudoCallIndex`, `EnsureLeaseActive`'s direct-signature
`create_lease` and Sudo-wrapped `update_lease_state`, the already-Active no-op path, "Substrate
signer key must use Ed25519", `maxTipBumpAttempts`); `control-plane/migrations/000004_workloads.sql`
(`worker_id`/`worker_lease_until` columns confirmed); `blockchain/pallets/` directory listing on
`origin/main` (confirmed: no `scheduling` pallet — ADR-038 unimplemented); `ROADMAP.md` (v3.0
section; "#34 — multiple Control Planes and scheduling relays | ADR-017" row);
`deployments/docker-compose.yml` (single `control-plane` service, shared `DATABASE_URL`,
`bridge-key.pem`, single `OPENINFRA_CONTROL_PLANE_ENDPOINT` per Agent); `git ls-tree origin/main
docs/adr/` plus `git branch -r` and `gh pr list --state all --search "040 OR multi-control-plane"`
(confirmed `039` is the highest existing number and nothing claims `040`).

Refs #34. Related: ADR-012 (§5 Stage 1, §6's ADR-017 gate this document fulfills, §7's rollback
rules followed literally, §2/§3/§4 inherited unchanged), ADR-039 (the event-log/witness substrate
this ADR's replicas sign through — §9's "second event-log writer" seam; its §3 signing basis
extended by §4 of this document; its §12 SLOs gate the storage-independence this document
deliberately does not claim), ADR-038 (the permissionless `schedule_workload` relay mechanism §3
pluralizes; its §8 rollback flags reused by §9; its #50 implementation is a sequencing dependency,
named not hidden), ADR-027 (its §1 CA deferral discharged by §4; its §2/§3 enrollment/renewal/
revocation machinery composed by §5), ADR-011 (the second-authenticated-client-class and
allowlist-push precedents §5 composes with; bonded registration as the contrast this ADR's
configuration-based admission deliberately is not), ADR-009 (the registration authority §3's table
leaves with the bridge account until #36), ADR-029 (the bridge-as-sole-signer findings and
`EscrowPaused` precedent), ADR-028 (the Agent's idempotent durable reservation §5/§6 rely on),
ADR-020 (#53/#56's mesh/discovery gate — untouched, cited to keep §4's peer set honest about what
Stage 1 is not), ADR-023/#36 (the identity/governance gate §3's table defers to).
