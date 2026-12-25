# ADR-064: Several Control Plane replicas and independent Portals, with no coordination protocol

## Status

Accepted (by the repository owner, in-session on 2026-12-21: the owner answered "ok" to the coordinator's recommendation to accept this ADR, in the project chat). The three open questions at the end are settled in the direction the Decision already takes: build the PostgreSQL advisory-lock gate, keep the 5-second jittered retry interval, and keep the Agent's endpoint list ordered.

Written by Claude Code for issue #34 at the repository owner's request ("tu peux dev tout ça", 2026-12-19). Slice 2 of §8 (the gate) shipped in the same pull request as this ADR; slices 3 to 5 follow.

It is not one of the gates named in ADR-012 §6. It narrows issue #34 to what ADR-043 left open there (see the first section of Context), and it settles a question ADR-040's proposal had answered the other way (a replicated Control Plane with a peer set and per-replica keys).

**Numbering note.** `064` follows ADR-063, the highest number on `main` when this was written. No open pull request claims it.

## Context

### What issue #34 asked for, and what is left of it

Issue #34 asked to "remove the single Control Plane assumption through independently operated replicas and a protocol for scheduling, Agent commands, and event propagation". Two decisions since then took most of that away:

- ADR-043 made the Control Plane an optional, untrusted Portal with no authority and no state of record. A protocol among Control Planes to agree on authority is therefore not needed: nothing is left for them to agree about.
- ADR-038 (permissionless `schedule_workload`), ADR-045 (the tenant signs it) and ADR-044 (the Agent reads the chain and pulls) carry "decentralized scheduling relays" and "no single Control Plane dependency".

The owner's decision on #220 (closed as superseded) confirmed it: multiple *replicated* Control Planes are no longer the direction. The comment on #34 says what remains: **running several independent Portals, which by ADR-043 §1 needs no coordination between them.**

That leaves two concrete problems, and this ADR settles both:

1. **Today's Control Plane is still a single process with background loops that assume nobody else runs them.** A second replica on the same PostgreSQL would be needed for upgrades without downtime and for surviving a host failure, and it must not duplicate a registration, an offer announcement or a nonce on the shared bridge account. Some of that already holds. Some does not.
2. **Agents, tenants and tools address one Control Plane endpoint.** The Agent has a single `control_plane.endpoint`, so one Portal's outage or one Portal's misbehavior is the Agent's outage or misbehavior.

### What already makes replicas safe, read from source

| Path | Mechanism | Where |
|---|---|---|
| Workload advance (REQUESTED to DEPLOYING, STOPPING) | `FOR UPDATE SKIP LOCKED` claim, a `worker_lease_until` fence, and every write gated on the observed `version`, `worker_id` and lease | `control-plane/internal/workloadapi/postgres.go` (`ClaimNext`) |
| Escrow settlement submissions | `FOR UPDATE SKIP LOCKED` claim; the file says two Control Plane instances can never claim the same row | `control-plane/internal/blockchainbridge/escrow.go:557` |
| Metering | `FOR UPDATE` on the provider and workload row | `control-plane/internal/metering/postgres.go` |
| Wallet login, Neutron ports, Cinder quotas | transaction-scoped advisory locks or `FOR UPDATE` | the three packages named in `grep` for `pg_advisory_xact_lock` |

### What does not, read from source

`control-plane/cmd/controlplane/main.go` starts two loops with `go ...Run(ctx)` and no claim or lock (a third, the resource-market offer reconciler, was removed by #407 when the Agent began publishing its own offer):

- `providerjoin.Reconciler` drives `provider_chain_registrations` rows to `FINALIZED` by submitting `register_provider_for` and a sudo-wrapped `set_status` through the bridge account.
- `pki.Reconciler` rebuilds the revocation set in Redis.

Two replicas running the first would both submit from the same account. The chain's nonce check turns that into noise at best (one extrinsic wins, the other fails and is retried and logged as an error) and into a stuck pool at worst, because the bridge account has one nonce sequence. The second is idempotent but redundant.

## Decision

### 1. Two deployment shapes, and no protocol between replicas in either

**Shape A: a replica set on one PostgreSQL (same operator).** For availability and zero-downtime upgrades of one operator's Control Plane. All replicas share the database and Redis. Request paths are leaderless, because every state change is already claimed and fenced as in the table above. Singleton loops (§2) are gated. Anything that signs from the bridge account without a claim is such a loop; today that is the provider-join reconciler.

**Shape B: independent Portals (different operators).** Each Portal has its own database and no key that can change a consensus fact (ADR-043 §1). It rebuilds its index from finalized chain state and the signed event log (ADR-039, `internal/portalindex`). It relays only extrinsics signed by their owners. Portals never talk to each other and never see each other's database. Two Portals agree because they read the same finalized facts, and disagree only by being stale. "Replication" between them is the chain.

No leader election, membership protocol, gossip, shared consensus log or inter-Portal RPC is added. A design that needs one has put authority back into the Portal and fails ADR-043 §2's kill test.

### 2. Singleton loops: a PostgreSQL advisory-lock gate (Shape A)

A loop that signs with the shared bridge account, or that must run once per fleet, runs only on the replica that holds a **session-level PostgreSQL advisory lock** named for the loop.

- **Lock key.** A fixed 64-bit key derived from the loop name (`providerjoin.reconciler`, `pki.reconciler`) by hashing, never from user input.
- **Held on a dedicated connection**, outside the pool, for the life of leadership. `pg_try_advisory_lock` is retried at an interval; a replica that does not get it stays a follower and tries again.
- **Failover is the database's.** If the holder's process or connection dies, PostgreSQL releases the lock and the next replica to retry takes it. The retry interval bounds the gap (default 5 seconds, jittered).
- **Fencing.** The holder pings the dedicated connection on every tick. A loop iteration starts only while the ping succeeds, and the iteration's context is cancelled when the connection is lost. An iteration already in flight when leadership is lost can still reach the chain once; that is safe because every chain write below is idempotent on its own key (see §3), and the gate is an efficiency and nonce-hygiene measure, not a correctness boundary.
- **Not a leader for authority.** Holding the lock grants nothing. A holder with the lock can do exactly what a lone Control Plane does today.
- **Redis is not used for the gate.** Redis holds only reconstructible state (`AGENTS.md`); a lock whose loss two holders cannot detect belongs in the authority-bearing database.

The request-path workers (`worker.Run`) are not gated: they are already safe and gating them would throw away the parallelism the claim gives.

### 3. No duplicate lease, deployment, stop, reward or reservation

Each must hold with any number of Control Plane replicas and independent Portals relaying at once. The rule is the same for every one: **the chain or a fenced database row is the only place a transition is decided, and a transition is keyed so that doing it twice is the same as doing it once.**

| Transition | Why a second attempt is harmless |
|---|---|
| Schedule a workload | `schedule_workload` is permissionless and keyed by the tenant-signed request (ADR-038 §2, ADR-045). Two Portals relaying the same signed extrinsic submit the same extrinsic hash; the pool and the nonce reject the duplicate. Relaying two *different* requests is two different workloads, which the tenant signed. |
| Lease creation | One lease per scheduled workload on the chain; the Control Plane's `AssignLease` is gated on `version` and `worker_id`. |
| Deployment | The Agent's executor is idempotent on `lease_id` (ADR-044 §6). A pushed and a pulled request for one lease make one container. |
| Stop | Stopping an already stopped or released lease is a no-op, and the state machine only moves forward. |
| Reward accrual | `RewardOrigin` is removed by ADR-047 (derived rewards); until then it is a gated singleton loop (§2). |
| Reservation | Reservations are on-chain lease records (ADR-038); a second one for the same capacity fails the capacity check. |

If an implementation slice finds a row of this table that does not hold, the slice fixes the transition's key, not the Portal. It does not add a coordinator.

### 4. Endpoints: the Agent and tools take a list, and trust none of it (Shape B)

- **The Agent's configuration gains `control_plane.endpoints`** (an ordered list), keeping `control_plane.endpoint` as a one-item list for compatibility. The Agent uses the first endpoint that completes the mTLS handshake and answers, keeps a bounded backoff per endpoint, and fails over on error or timeout. Retries are bounded (`AGENTS.md`) and jittered; a flapping endpoint is quarantined for an escalating interval.
- **A Portal is never trusted for a fact.** Anything an endpoint returns that matters (a deployment, a stop, a lease) is checked by the Agent against finalized chain state with ADR-044 §3's checks. Until the Agent reads the chain itself (ADR-044 Phase A is done, Phase B in flight), the compatibility mode keeps today's push channel and adds no chain access: the Agent still never talks to the chain beyond ADR-044 §2.
- **A Byzantine relay can only withhold or delay.** It cannot forge a commitment, so its worst effect is that the Agent waits for the next endpoint or for ADR-038's `DeploymentTimeout`.
- **Replay.** A replayed `DeployRequest` for a `lease_id` already deployed, stopped or released is answered from the executor's persistent `lease_id` mapping and changes nothing. A request older than the lease's finalized state is refused.
- **Tenants and tools** (`workloadctl`, `tenantctl`, the CLI of ADR-062) take the same list. Because they sign their own extrinsics, they can send the same signed bytes to several Portals, or to a chain node directly (ADR-043 §2, K2).

### 5. Peer discovery and admission

**Discovery is configuration for now.** The endpoint list is operator-supplied. A decentralized directory (on-chain Portal registry or DHT) is Stage 3 (#56), and this ADR adds no on-chain state for it. It names one rule so that the later design does not have to undo anything: a directory entry is a hint for reachability, never a source of trust (the same posture ADR-044 §1 takes for boot nodes).

**Admission is per-key, not per-Portal.** A Portal admits no peers because it has none. What it admits is callers:

- Agents by the mTLS identity ADR-027 already issues, bound to an on-chain provider account;
- tenants by a wallet signature (ADR-014) or a tenant API key (`internal/userauth`);
- anonymous reads only on endpoints that return public, content-addressed or chain-derived data.

### 6. Rate limits and abuse resistance

- Per-identity token buckets at every Portal (`internal/ratelimit`), with a separate lower budget for unauthenticated calls, bounded request and response sizes and bounded body-read time. They protect that Portal only. Nothing is shared among Portals, and none needs to be.
- Cost of abuse that reaches the chain is priced by the chain: ADR-046 (fees and anti-spam). A Portal does not pay for a tenant's extrinsic, and a Portal that relays signed extrinsics for free to everyone sets its own limits.
- A Portal that serves wrong data is detectable by the client: the client checks it against finalized chain state or against a second Portal, and drops it from its list. That is the entire "reputation" a Portal needs; no on-chain Portal reputation is proposed.

### 7. Upgrade compatibility

- **Protobuf.** `buf breaking` already guards `protocol/proto`. A Portal must serve version N and N-1 of `ControlPlaneService` and `ProviderAgentService` for one release, so a mixed fleet during a rolling upgrade does not break Agents.
- **Runtime.** The exact-match `spec_version` and `transaction_version` rule of `blockchainbridge` (and the Agent's, ADR-044 §1) is unchanged. A replica built for another runtime refuses to sign and reports degraded; it keeps serving reads.
- **Schema.** `control-plane/migrations` stay forward-only and additive per release (expand, then contract in a later release). A rolling upgrade is safe because release N tolerates the schema of N-1 and N+1 until the contract step.

### 8. Slices

1. **This ADR.**
2. **`internal/singleton`: the advisory-lock gate** (§2), wired for the two loops in `cmd/controlplane/main.go`, with tests against two real instances on one PostgreSQL. No proto, no runtime, no Agent change.
3. **Agent `control_plane.endpoints` with bounded failover** (§4), Rust, `agent-cli` and `agent-core` config. Depends on the Agent-side files #228 is also touching; start after its Phase B settles, or rebase onto it.
4. **E2E suite `70-multi-portal`**: two Control Plane replicas on one PostgreSQL plus a third Portal with its own database; partition, kill the gate holder, replay, a Byzantine relay that returns a wrong deployment, recovery. Runs from a branch of `tests/e2e/` and joins the nightly job with the K1 to K9 kill test (#338).
5. **Tenant tools take an endpoint list** (§4).

Each is a separate pull request. Slices 2, 3 and 5 are independent of each other.

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Two replicas sign from the bridge account | Nonce collisions, stuck pool | §2 gate; chain writes idempotent on their own keys (§3) |
| A replica loses its lock but keeps running an iteration | One extra submission | Idempotent chain writes; iteration context cancelled on lost connection |
| Gate holder is partitioned from PostgreSQL but alive | It stops (ping fails); another replica takes over after the retry interval | Fencing by ping; PostgreSQL releases the lock when the session dies |
| PostgreSQL itself is down | No gated loop runs and no request path advances | Same as today: PostgreSQL is a single point of availability for Shape A. ADR-039 is what removes it, not this ADR |
| Byzantine Portal returns a forged deployment or lease | Agent deploys wrong workload | Agent verifies against finalized commitments (ADR-044 §3); refuses on mismatch |
| Byzantine Portal withholds | Workload not deployed through that Portal | Agent fails over; `DeploymentTimeout` and `abandon_unstarted_lease` release capacity |
| Replay of an old request | Duplicate deployment, resurrected stop | Executor idempotent on `lease_id`; finality gate (§4) |
| A flood of requests at one Portal | That Portal degrades | Per-identity limits (§6); clients fail over |
| An endpoint list is tampered with | Agent contacts a hostile Portal | The list is operator configuration, not network-supplied; every answer is verified anyway |
| Mixed-version fleet during upgrade | Agents and replicas misread each other | §7 N and N-1 rule; exact-match runtime check |

## Tests required

1. **Gate, exclusion.** Two gate instances on one PostgreSQL, one loop: exactly one runs it. Run for many ticks; count executions per instance.
2. **Gate, failover.** Kill the holder (close its dedicated connection); the other takes over within the retry interval plus jitter, and the loop continues without a skipped or doubled iteration beyond the one in flight.
3. **Gate, loss of connection.** The holder's connection is severed while the loop is idle and while it is mid-iteration; the iteration's context is cancelled and the holder reports follower.
4. **Gate, key stability.** The lock key for a loop name is stable across runs and distinct across the loop names.
5. **Two replicas, one registration.** Two Control Plane processes on one PostgreSQL, one chain, one provider join: one `register_provider_for` extrinsic reaches the chain.
6. **Agent failover.** First endpoint refuses, times out, then recovers; the Agent uses the second, then returns to the first after quarantine. Retries are bounded.
7. **Byzantine relay.** An endpoint returns a `DeployRequest` whose definition hash does not match the lease's finalized commitment; the Agent refuses it and records why.
8. **Replay.** A replayed `Deploy` for a deployed and for a stopped lease changes nothing.
9. **Partition and recovery** (E2E, slice 4). Partition one replica from PostgreSQL, then from the chain; heal; no duplicate extrinsic, no stuck workload.
10. **Rolling upgrade.** Version N-1 and N replicas serve one Agent; no `buf breaking` violation; migrations apply in order and the old replica keeps working after the expand step.

## Out of scope

- Any protocol between Portals, any shared consensus log, any leader whose identity matters to a client.
- A decentralized Portal directory (#56) and Portal reputation on the chain.
- Replicating PostgreSQL (ADR-039 and #33).
- Removing the bridge sudo key (#337) and moving rewards and challenges off root origins (ADR-047). When they land, the gate in §2 shrinks to the loops that remain.
- Agent chain access and pull dispatch (ADR-044, #228) and on-chain orchestration (ADR-038, #50). This ADR assumes them and changes none of their rules.

## Consequences

- A second replica of today's Control Plane can run safely on one PostgreSQL after slice 2, which gives zero-downtime upgrades and host-failure recovery for one operator.
- Anyone can run an independent Portal without asking anyone, because there is nothing to join.
- The Agent survives the loss of any one Portal after slice 3.
- PostgreSQL remains the availability point for Shape A until ADR-039's migration.
- No new database, language, framework or component boundary is introduced. This ADR needs no change to a runtime, a proto or the Agent's chain access.

## Open questions (settled at acceptance, 2026-12-21)

1. **Gate lock in PostgreSQL, or no gate?** Alternative: document that a Control Plane runs as a single replica and rely on Portals (Shape B) for availability. That removes slice 2 and the HA of Shape A, and leaves a hard single-process dependency for the operator's bridge loops. Recommended: build the gate; it is about 200 lines and removes the duplicate-submission risk.
2. **Retry interval for the gate.** Proposed 5 seconds with jitter, matching the 15-second heartbeat cadence. Longer lowers database load; shorter lowers the failover gap.
3. **Endpoint ordering in the Agent.** Proposed: ordered list with failover. Alternative: random choice per request for load spreading. Recommended: ordered, because it keeps mTLS sessions and the join binding (ADR-050 slice 6) on one endpoint at a time.

## Verification

Checked against `main` on 2026-12-19: `workloadapi.ClaimNext` and `escrow.go` claims use `FOR UPDATE SKIP LOCKED`; `cmd/controlplane/main.go` starts the two loops of §Context without a lock; the Agent reads a single `control_plane.endpoint`; the highest ADR number on `main` is 063. No command was run for this ADR beyond reading those files, and no code is changed by it.

## Amendment 1: a stop names its lease (Proposed)

Status: Proposed. It adds a rule to the "Stop" row of §3.

`StopRequest` and `StopKeepingDataRequest` carry the `lease_id` the caller stops the workload under. The Agent compares it with the lease of its record, or, for a workload it has no record of, with the `openinfra.lease_id` label of the container. It refuses another lease with `FailedPrecondition`, before anything is stopped or given up. While it pins several Portal keys it also refuses a stop that names no lease; with one key it accepts it, so that a Control Plane that predates the field keeps working.

A lease id is public on chain. The check therefore catches a stop sent about the wrong lease; it does not authenticate the caller, which the mTLS key pin does (§5).

**Upgrade order.** Update the Control Plane before pinning a second Portal key, including the old and new key of a rotation: an older Control Plane names no lease and its stops are then refused.

## Amendment 2: which Portal may act on a workload (Accepted)

Status: Accepted by Florian, the repository owner, on 2026-12-25: Portals of different owners may serve the same Agents, and each provider chooses the ones it accepts.

**The right comes from the lease's consumer.** In the Agent's configuration, each group of pinned keys is one Portal and names the chain account that signs its leases. The Agent takes a deployment, a stop (`Stop`, `StopKeepingData`) or `DeleteVolume` from a group only when the consumer of the finalized lease is that group's account. A lease's consumer never changes, so the same rule covers a deployment sent again, a record made before this rule, and the rotation of a Portal's keys.

A deployment mounts only volumes that carry its own lease's consumer. This holds with one Portal too, and on both deploy paths.

- The record keeps the consumer in a field of its own, written at deployment, so that a stop still works while the chain cannot be read. It is kept beside each volume too, which outlives the stop; with several groups, a volume or a container that carries no consumer or lease is refused.
- The mark that forbids a later deployment of a stopped workload belongs to the pair of lease and workload, not to the workload id alone. With VM workloads switched on, the lease is kept beside the VM's name; until that is built, the Agent refuses to start with several groups and VM workloads on.
- With several groups, the Agent refuses to start in `chain_mode: off`, or when one key or account is in two groups.
- **A Portal learns of its own workloads only.** `GetWorkloadStatus` and `GetUsageSummary` follow the same rule. Each group also names its Control Plane addresses among `control_plane.endpoints`, each address in exactly one group. A heartbeat lists only the workloads of the account whose address receives it, and a workload's provider events go to its own account's addresses; a workload with no known consumer, or of no group's account, is listed and sent nowhere. The Agent joins, heartbeats and renews its certificate with each group on its own, among that group's addresses, and keeps one certificate per account. The disconnect rule of ADR-028 applies per group. The validator list comes from the chain, which groups require, so no Portal supplies it.
- A group with addresses names the server name their certificate must carry, different from every other group's, and may name the CA that signs it. A certificate that is valid for one Portal is then refused on another's address.
- Each Portal's provider events have a queue and a worker of their own, so one that answers late, or not at all, delays its own only. One that does not answer is also left alone for a minute.
- With groups, the join is bound to the TLS connection that carries it (ADR-050 §3, the bound composite signature). The Agent joins no Portal that does not bind it.
- What a group needs is checked again each time the file is read. Changing between a flat list and groups, or giving an address to another group, needs a restart.
- **One Portal is unchanged.** A flat list of keys with no account named, as today, is one Portal and keeps the behaviour of Amendment 1.

**Workloads pulled from the chain.** `pull` is an Agent mode that still takes deployments sent by a Portal; a pulled workload is one the Agent deploys from a lease that its tenant signed. No Portal account signed that lease, so no Portal may ask for its stop. The tenant ends the lease on chain with the same key, and the Agent obeys without any Portal. A separate signed stop, relayed by a Portal, is not added.

Tests required: two groups, where one cannot deploy, stop, give up or delete the volumes of the other's workload, nor read its status or usage; a heartbeat and a provider event that reach only their account's address; no Portal can stop a pulled workload; a record without the new field; a stop while the chain cannot be read; a flat list behaves as today.
