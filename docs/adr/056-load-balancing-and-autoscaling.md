# ADR-056: Load balancing and autoscaling (ELB and Auto Scaling equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). Prerequisite for phase 2: the gateway ADR (#54) must be accepted first. Acceptance does not lift the ADR-019 gate for runtime orchestration or the ADR-038 amendment gate; no autoscaler or failover code before those. Written in response to issue #348 (Refs #348). Nothing here is implemented by
this document. Acceptance is the repository owner's decision, per the convention of ADR-043 to ADR-050.
Implementation issues are not opened by this ADR.

Gate status, stated up front: this ADR lifts no `AGENTS.md` prohibition by itself. Its routing part
(§3, §4 Phase 2) depends on gateway nodes (#54), for which no ADR exists, and on the P2P mesh gate
(ADR-020, not accepted). Its autoscaling and automatic replacement parts (§4 Phase 3) start or move
workloads, which is runtime orchestration: the prohibition lifted by ADR-038 covers only #50 and the
provider-reselection slice of #62. **The autoscaler needs that gate, or a new accepted ADR, before any
code.**

**Numbering note.** `056` is the number the author requested for this document. On `main` at the time
of writing, `docs/adr/` holds `001`–`051` (with the two existing `009` files) and no `052`, `054` or
`055`. `053` (tenant observability, issue #343) exists only on branch
`claude/adr-053-tenant-observability`, as a Proposed document. Its numbering is not confirmed by this
ADR.

## Context

### The requirement

Issue #348 is part of the roadmap toward a fully decentralized equivalent of AWS (tracking issue #255,
section P4). Its equivalent is Elastic Load Balancing plus Auto Scaling Groups. The issue states the gap
as: a workload is one lease on one provider, with no replica group, no load distribution and no scaling.
Its acceptance criteria are:

- a service with 3 replicas stays reachable when one provider is killed;
- a rise in load starts one more replica, which is removed after the load falls.

The issue also lists four building blocks: the service notion (N leases signed by the tenant on distinct
providers, per ADR-026 zones), health checks by gateways (#54) or validators, load distribution in the
ingress gateways (#54) without a central point, and autoscaling driven by the tenant from signed metrics
(#343), with min, max and thresholds. Replacement of a dead replica is linked to #62.

### What exists today (checked against source on `main`, commit `645b49f`)

- **One workload is one lease on one provider.** The orchestrator's `SCHEDULING` state ranks providers,
  takes the single `decision.Selected` and assigns one lease (`control-plane/internal/orchestrator/worker.go:267-281`,
  `AssignLease` in `control-plane/internal/workloadapi/postgres.go:670`). The `workloads` table holds one
  `lease_id`, declared `UNIQUE` (`control-plane/migrations/000004_workloads.sql:12`). There is no field, table
  or message for a group of replicas.
- **The scheduler is a single-candidate scorer, not a thin stub.** `control-plane/internal/scheduler/rank.go`
  is 471 lines. `Ranker.Rank` (`rank.go:219`) returns one `Decision` whose `Selected` field names one provider
  (`rank.go:171`). It scores fit and reputation and has no notion of a set of providers, anti-affinity between
  replicas, or a desired count. The note "thin (~85 LOC)" in `CLAUDE.md` and the "minimal scorer" note in
  `AGENTS.md` are **not confirmed** by the code: the file is larger than that note says. It is still a
  single-placement scorer, which is the relevant fact for this ADR.
- **Replica, load-balancer and autoscaling types do not exist.** A search of `control-plane/` and
  `provider-agent/` (Go and Rust sources) for `replica`, `autoscal`, `load balanc`, `ingress` and `gateway`
  finds no replica-set, load-balancer, ingress or scaling code. The `gateway` hits are an IPFS frontend
  origin setting (`control-plane/cmd/controlplane/main.go:348`) and unrelated text. The `.proto` files were
  not grepped for these words; the statement covers the Go and Rust sources only.
- **No ingress path exists.** The Control Plane's workload RPCs are `GetWorkload` and `StopWorkload`
  (`protocol/proto/openinfra/controlplane/v1/control_plane.proto:38-39`), plus `SubmitWorkload`. The Agent's
  `DeployRequest` carries one `lease_id`, one `image`, and `lease_end` at field 5
  (`protocol/proto/openinfra/agent/v1/agent.proto:82-97`). No gateway or proxy process exists in the repository.
- **Health is a heartbeat cache, read only by the Control Plane.** Accepted heartbeats are cached in Redis under
  `openinfra:heartbeat:` (`control-plane/internal/providerjoin/redis.go:13`). A tenant cannot read them.
- **Metrics are zero stubs.** The Agent's five usage counters are documented as honest zero stubs
  (`provider-agent/crates/agent-api/src/lib.rs:167`). `StreamMetrics` returns
  `Status::unimplemented` (`provider-agent/crates/agent-api/src/lib.rs:948`; RPC declared at
  `agent.proto:18`). Real per-container metrics are issue #146; the tenant observation path is #343, which
  ADR-053 (branch only) addresses.
- **Per-replica resource limits exist.** The executor sets memory, `nano_cpus`, `pids_limit` and
  `security_opt: no-new-privileges:true` on each container (`provider-agent/crates/agent-executor/src/lib.rs:518-522`).
  The Agent refuses work above `max_workloads` (`agent-executor/src/lib.rs:843`, reserved at `:1435`).
  Each replica inherits these limits unchanged; nothing in this ADR relaxes them.
- **Scheduling by lease is idempotent on the workload hash.** ADR-038 §2 keys `schedule_workload`'s idempotency
  on `workload_id_hash`, a commitment to the exact definition. Two replicas with identical definitions would
  therefore collapse into one lease. This affects the design in §1 below.
- **Operator-level collusion is not solved.** ADR-012 §2 accepts that distinct accounts controlled by one
  human are indistinguishable on-chain. Replica diversity across "distinct providers" is therefore only as
  strong as the zone and operator diversity the chain can see, which is self-declared (ADR-026).

## Decision

### 1. Vocabulary and data shape

| Term | Meaning |
|---|---|
| **Service** | A tenant-signed, off-chain spec: replica count (`desired`, with `min` and `max`), placement constraints (zone, VM capability, minimum reputation), the workload definition template, and routing weights. Signed by the tenant's wallet key (ADR-045 identity). |
| **Replica group** | The set of leases created from one service spec revision. Identified by a group id and the hash of the signed spec. |
| **Replica** | One ordinary workload with its own lease, scheduled through ADR-038's `schedule_workload`. Nothing about a replica is special to the chain. |
| **Endpoint** | A tenant-visible, stable address for a group. Name resolution is #55 and is out of scope. |

**Idempotency fix (required).** Each replica's `WorkloadDefinition` must include a `replica_group_id` and a
`replica_index`. Without them, identical replicas hash to one `workload_id_hash` and ADR-038's idempotency
returns one lease for all of them. This is an additive `protocol/proto` change to `WorkloadDefinition`,
needing consumer analysis at implementation (Go orchestrator, Rust Agent, `buf breaking`), per `AGENTS.md`.

**Commitment.** The group's spec hash is carried in every replica's definition. It is optionally anchored
on-chain as the 32-byte hash alone (ADR-012 §3 permits hashes and commitments). The spec body is never on-chain.

### 2. Who decides what: no Control Plane authority

The Control Plane holds no authority over any of the decisions below, including transitionally. Every
decision is either a tenant signature, a chain function of finalized state (ADR-038), or a pure function that
any gateway or observer can recompute.

| Decision | Decided by | Inputs | How the tenant sees and overrides it |
|---|---|---|---|
| Which provider runs each replica | Chain: `schedule_workload` (ADR-038), permissionless | Replica definition, finalized capacity and reputation | Tenant sees the lease and `ScheduledLeases` record (K9). Tenant cannot name a provider; that is ADR-038's rule and is kept. |
| Anti-affinity between replicas (distinct providers, zones) | **Chain, as a deterministic function of the group commitment** (requires an ADR-038 amendment, see Open questions 2) | Group id, replica index, finalized offers | Visible from finalized state. Not caller-chosen. |
| Desired count, static | Tenant, by a signed spec revision | Spec | Tenant signs a new revision. |
| Health of a replica | Signed observations by independent observers: gateway nodes (#54) and Network Validators (ADR-011) | Probe results, each with observer key, sequence and deadline (ADR-012 §4 replay rule) | Tenant reads the observations behind any routing decision. Agent self-reports are input only, never sole evidence. |
| Which replicas receive traffic, and in what share | Each gateway, as a pure function of: finalized group state, signed observations inside the window, and the weights in the signed spec | Above | Tenant pins or changes weights by a new spec revision. Any party can recompute the table. |
| Autoscaling: desired count changes | Tenant-held policy, evaluated by the tenant's own client (or an agent the tenant runs). Output: a **tenant-signed scale intent** (new desired count, sequence, deadline). | Signed metrics (#343), policy thresholds | Tenant overrides by signing a different intent or a new policy. The policy can be paused by the tenant. |
| Creating or stopping a replica after scale intent | Chain (tenant-signed lease transitions, ADR-043 row "Lease lifecycle") | Signed scale intent | Tenant can stop any replica it owns. |
| Replacing a dead replica | Chain scheduling, **only after #62's follow-up ADR** (failure detection, fencing) | Observations, lease state | Tenant can refuse replacement by signing a lower desired count. |

**Routing without moving workloads.** Removing a dead replica from the routing table starts or moves
nothing; it is a gateway's pure function over observations. This is why the first acceptance criterion
(3 replicas, one provider killed, still reachable) can be met by routing alone once the gateway exists.
Placing a new replica is workload orchestration and is gated separately (§4 Phase 3).

**No Portal or Control Plane in any path.** A tenant's policy client, a gateway's routing function and a
validator's probe all read finalized chain state and signed observations directly. A Portal may run any of
them as a convenience; the protocol never requires one (ADR-043 §1).

### 3. Health and metrics: off-chain, reconstructible, signed

- **Observations** are signed by the observer and carry a subject (replica lease id), a sequence and a
  deadline, per ADR-012 §4. They are cached in reconstructible stores (the existing Redis pattern, as in
  `providerjoin/redis.go:13`) and, if they must be shared between gateways, replicated under ADR-039's
  accepted data plane. **No new database or storage layer is introduced** (see Out of scope).
- **On-chain**: at most one 32-byte commitment per observation batch, and only if a validator dispute needs
  it. Detailed per-request or per-second metrics never go on-chain (`AGENTS.md`, ADR-012 §3).
- **Routing tables** are derived state. A gateway that loses its table rebuilds it from §2's inputs. A
  routing table is never authoritative: a request that cannot be routed fails with an explicit error, never
  a silent empty result (ADR-012 §4, data availability).
- **Data class**: replica health and metrics are "Metrics" in ADR-012 §3: replicated and cached, bounded window,
  never on-chain.

### 4. Staged rollout and gates (ADR-012 §7)

| Phase | Scope | Gate |
|---|---|---|
| **Phase 1: static replica set** | Tenant submits N replica definitions (with the §1 fields) through the existing ADR-038 path. No gateway, no scaling, no movement. | ADR-038 amendment for anti-affinity (Open questions 2); the §1 proto change. |
| **Phase 2: routing gateway** | Gateway nodes compute weights from §2 and §3 inputs. Tenant endpoint address (name resolution #55 out of scope). | **#54 has no ADR.** Gateways sit on the packet path, which ADR-043 §3 and ADR-012 §5 place in Stage 2; the mesh gate is ADR-020 (not accepted). Phase 2 needs ADR-020 and a #54 ADR. Signed observations need #343 (ADR-053, branch only). |
| **Phase 3a: autoscaling** | Tenant policy produces signed scale intents; chain creates or stops replicas. | **New ADR.** Starting and stopping workloads on a scale signal is runtime orchestration. ADR-038 lifts it only for #50 and reselection. The new ADR must name the gate ADR-012 §6 requires. |
| **Phase 3b: automatic replacement** | Dead replica replaced by a new scheduled lease. | #62's follow-up ADR (failure detection, fencing, bounded migration retries; ADR-038 §9). |

**Rollback.** Phase 1: tenant stops the replicas it owns. Phase 2: tenant publishes a spec revision with one
replica and uses that replica's own address (or the single-lease path that exists today). Phase 3a: tenant
signs a fixed desired count and pauses the policy. No rollback re-grants an authority to the Control Plane.

### 5. Kill-test assessment (ADR-043 §2)

Reported row by row, as ADR-043 requires; this ADR does not claim a pass for the whole feature.

| Row | Effect of this design |
|---|---|
| K2, K3 | Phase 1 replicas use the existing permissionless path. Passes once the anti-affinity amendment exists. |
| K4, K5 | Unchanged. Each replica is deployed and stopped as any lease is (ADR-044 Phase A/B). |
| K6, K7 | Unchanged. Each replica is metered and settled through its own lease. |
| K8 | Replicas reaching each other is the mesh (ADR-020). Not solved here. |
| K9 | Group state is reconstructible from finalized leases and the signed spec. Route tables are reconstructible from observations. |
| K1 | Not affected. |

## Threat model

| Threat | Effect | Mitigation direction |
|---|---|---|
| Replicas placed on one operator's providers (Sybil) | Looks redundant; fails together | Zone diversity (ADR-026) is self-declared. Operator collusion is not solved (ADR-012 §2). The tenant must see placement, and the spec may require a minimum zone count, but neither proves operator independence. |
| Gateway blackholes or selectively drops a replica's traffic | Silent loss of availability | Route tables are public derived state (§3); any party can recompute and compare. Gateways never see tenant plaintext (ADR-012 §2, gateway trust). |
| Gateway intercepts tenant traffic | Confidentiality loss | Traffic is end-to-end protected through the gateway (ADR-012 §2). Gateway trust is limited to reachability. |
| Provider forges health or metrics | Bad replica kept in or pulled from rotation | Observations are signed by independent observers (§3); Agent self-reports are not sufficient alone; validators sample (ADR-011). |
| Stolen tenant policy key scales up | Cost exhaustion, billing abuse | `max` in the signed spec; per-group and per-tenant replica caps; metered and escrowed (ADR-029). A stolen key can be rotated (ADR-050). |
| Scale-intent replay | Repeated scale-out or scale-in | Sequence and deadline on every intent (ADR-012 §4). |
| Scale oscillation (flapping) | Churn, cost, instability | Cooldown and hysteresis are spec fields (Open questions 1). Not a security boundary alone. |
| Routing table divergence between gateways | Inconsistent results for one client | Pure function of the same inputs; divergence is detectable by recomputation. Staleness bound: observation window (Open questions 4). |
| Replica count as denial of service | Capacity exhaustion | Maximum replicas per group and per tenant; `max_workloads` per Agent (`agent-executor/src/lib.rs:843`); fees and anti-spam (ADR-046). |
| Container escape from a replica | Host compromise | Unchanged. Each replica keeps quotas and `no-new-privileges` (`agent-executor/src/lib.rs:518-522`). |

## Tests required

A future implementation must pass the following. Each stage adds its own.

1. **Replica identity**: two replicas with identical templates but different `replica_index` produce distinct
   `workload_id_hash` values and two leases; identical indices are refused or idempotent, never double-leased.
2. **Anti-affinity**: N replicas of one group land on N distinct providers when the finalized offers allow it;
   with fewer eligible providers, scheduling reports the shortfall explicitly, never a silent smaller group.
3. **Failover by routing**: a 3-replica group with one replica's provider killed keeps the endpoint reachable
   and routes only to live replicas, with no workload moved (acceptance criterion 1).
4. **Route determinism**: two gateways given the same finalized state and observations produce identical route
   tables; a gateway that is restarted rebuilds the same table.
5. **Explicit failure**: a group with zero routable replicas returns an explicit error, never an empty success.
6. **Observation integrity**: an observation with a stale sequence, a past deadline, or a bad signature is
   rejected; an Agent self-report alone never changes routing.
7. **No Control Plane**: route and scale decisions complete with the Control Plane process absent
   (K9 reconstruction).
8. **Autoscaling up** (Phase 3a): a signed scale intent above current desired count creates the new replica
   via the chain path; a rise above `max` is refused.
9. **Autoscaling down**: a signed scale intent below desired count stops the chosen replica only after the
   tenant's signed intent; no replica stops without it.
10. **Replay**: a repeated scale intent with an old sequence is a no-op.
11. **Cooldown and hysteresis**: a load signal oscillating within the band produces no more scale changes than
    the spec allows.
12. **Caps**: replica count above the per-group and per-tenant caps is refused; `max_workloads` still applies
    per Agent.
13. **Quota regression**: every replica's container has the memory, CPU, PID and `no-new-privileges` settings
    (`agent-executor/src/lib.rs:518-522`).
14. **Wire compatibility**: `buf breaking` passes for `WorkloadDefinition`; an old Agent ignores the new fields.
15. **Rollback**: pausing the policy freezes the group at its current desired count; a single-replica spec
    routes as today.

## Out of scope

- **Gateway nodes and ingress** (#54). No ADR exists. Phase 2 depends on it.
- **P2P mesh and peer authentication** (ADR-020, not accepted). Replica-to-replica traffic and gateway peering
  depend on it.
- **Name resolution and DNS** (#55) and **DHT discovery** (#56).
- **Failure detection, fencing and bounded migration retries** for #62 (needs its follow-up ADR, ADR-038 §9).
- **Volume reattachment** for replicas with block storage (#59).
- **New database or storage layer.** None is introduced. Any new database or storage layer needs its own ADR
  under ADR-012 §6 (ADR-024/ADR-039 for replicated off-chain data, ADR-021 for decentralized storage). The
  replicated observation store named in §3 reuses ADR-039's accepted plane; it adds no store.
- **Real metric collection** (#146) and the tenant observation path (#343, ADR-053 on branch).
- **Scaling policy values, pricing and SLO targets.** These are product choices; see Open questions.
- **Billing per replica** (ADR-029, ADR-030).
- **VM replicas** under ADR-033. This ADR covers Docker replicas (ADR-006).
- **Kubernetes** is prohibited under ADR-006. No Kubernetes horizontal autoscaler, service mesh or ingress
  controller may be used.
- **Changes to the single-lease path.** `pallet-lease::create_lease` and `schedule_workload` keep their
  signatures (ADR-038 §2).

## Consequences

- Issue #348 gains a decision and a staged path. Its routing criterion can be met before its scaling criterion.
- ADR-038 needs an amendment: anti-affinity for replica groups (a deterministic function of the group
  commitment, not a caller-named provider), which keeps ADR-038's principle that no caller can name a provider.
- `WorkloadDefinition` gains `replica_group_id` and `replica_index` (additive proto change).
- A future Phase 2 gateway path adds a process on the tenant packet path, which ADR-043 §1 forbids for a Portal.
  It is therefore a Gateway node (ADR-012 §1), not a Portal, and must be judged against #54's ADR, not this one.
- The autoscaler is a tenant-held client. It has no chain authority of its own, and the tenant can replace it.
- The "thin scheduler" notes in `CLAUDE.md` and `AGENTS.md` do not match the 471-line `rank.go`. Correcting
  those notes is separate work and is not done here.

## Decisions (accepted 2026-12-18)

- Q1 (scaling policy, partly): the policy is a fixed rule set at first. A tenant's own code comes later. Reason: a fixed rule set is simpler to audit.
- Q2 (anti-affinity, partly): replicas must land on distinct providers. When the finalized offers cannot satisfy this, refuse, and do not schedule a smaller group. Reason: a silent shortfall hides the failure from the tenant.
- Q3 (gateway ADR #54): recorded as a prerequisite for phase 2. Not decided by this ADR. Reason: not stated in the decision card.
- Provider plaintext visibility (not a numbered question in this ADR): not applicable here, no decision needed. Reason: not stated in the decision card.

## Open questions for the accepting reviewer

1. **Scaling policy, thresholds and signals**: which signals (CPU, memory, request rate, latency), default
   thresholds, and cooldown and hysteresis values. Product choice. (The fixed-rule-set versus tenant-code
   question is decided; see Decisions.)
2. **Anti-affinity amendment to ADR-038, zones**: must replicas also land on distinct zones (ADR-026), in
   addition to distinct providers? The shortfall rule is decided; see Decisions.
4. **Observation window and quorum**: how long an observation stays valid, how many independent observers
   must agree before a replica is removed from routing, and the staleness bound for route tables.
5. **Replica caps**: maximum replicas per group and per tenant. The value is a product and capacity choice,
   and must be bounded by the runtime.
6. **Pricing**: how replica-hours are priced and escrowed (ADR-029, ADR-030). Product choice.
7. **SLO targets**: availability percentage, maximum time to route around a dead replica, maximum time to
   replace one. These are product choices and tie into the observation window (question 4).
8. **Autoscaler gate**: is Phase 3a covered by a new ADR (numbered at submission), or by an amendment to
   ADR-038 with #62's follow-up? The author recommends a new ADR, because scaling and failover are separate
   failure modes.
9. **Policy custody**: should a Portal be allowed to hold a tenant's policy key for convenience (ADR-043 §8),
   or must the policy always be tenant-held?
10. **Interaction with #343's signing scheme**: observations must use the composite Ed25519 + ML-DSA signature
    for long-lived identities (ADR-050), which the observer keys must follow.

## Verification

Read in full: `AGENTS.md`; `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`;
`docs/adr/043-control-plane-optional-end-state.md`; `docs/adr/038-on-chain-workload-orchestration.md`;
`docs/adr/044-agent-chain-access-and-pull-dispatch.md`. Read in part (Status and the sections cited):
`docs/adr/050-post-quantum-hybrid-signatures.md`, `docs/adr/048-no-nist-p256.md`,
`docs/adr/046-transaction-fees-and-anti-spam.md`, `docs/adr/006-docker-runtime.md`,
`docs/adr/026-availability-zone-selection.md` and `docs/adr/028-provider-agent-disconnected-mode.md` (Status).
Style was taken from ADR-043 to ADR-050. Read in part: `docs/adr/053-tenant-observability.md` from
`origin/claude/adr-053-tenant-observability` (not on `main`, Proposed).
Issue #348 was read with `gh api repos/flo2517/openinfra/issues/348`.

Checked against source on `main` at `645b49f`:
`control-plane/internal/scheduler/rank.go` (471 lines by `wc -l`; `Decision` at `:171`, `Rank` at `:219`);
`control-plane/internal/orchestrator/worker.go` (`processOne` `:259`, `SCHEDULING` `:267-281`, `LEASE_PENDING`
`:292`, `DEPLOYING` `:327`, `retry` `:481`, attempt cap `:483`);
`control-plane/internal/workloadapi/postgres.go:670` (`AssignLease`);
`control-plane/internal/workloadapi/service.go:107` (`ProviderCapacity`);
`control-plane/migrations/000004_workloads.sql:12` (`lease_id UNIQUE`);
`control-plane/internal/providerjoin/redis.go:13` (heartbeat key prefix);
`control-plane/cmd/controlplane/main.go:348` (IPFS gateway, unrelated);
`protocol/proto/openinfra/controlplane/v1/control_plane.proto:38-39`;
`protocol/proto/openinfra/agent/v1/agent.proto:18,82-97`;
`provider-agent/crates/agent-api/src/lib.rs:167,948`;
`provider-agent/crates/agent-executor/src/lib.rs:518-522,843,1435`.
Grep over `control-plane/` and `provider-agent/` for `replica`, `autoscal`, `load balanc`, `ingress`, `gateway`:
no replica, load-balancer, ingress or scaling code found.

Not verified: `ADR-053`'s own line citations, which are on its branch and were not rechecked here; the
`.proto` files were not grepped for replica or ingress terms; the Phase 3 scaling and billing behaviour is
designed here, not checked against any running system; nothing was built or tested (docs-only change).

Refs #348. Related: #54 (gateway nodes, no ADR), #62 (auto-healing), #146 (real metrics), #343 (tenant
observation, ADR-053), #255 (roadmap tracker), ADR-012, ADR-020 (not accepted), ADR-026 (zones),
ADR-038 (scheduling), ADR-043 (kill test), ADR-044 (pull dispatch), ADR-050 (signatures).

## Amendment 1 (Accepted): the replica-group commitment

**Status: Accepted, decided by the coordinator under the owner's delegation for technical ADRs.** It follows the security read of #1184 at 434e8269 and of #1186 at 4f593893. It changes no runtime code. The pallet already accepts the commitment as a caller's idempotency key, and this amendment says how a client forms it.

**Why it is needed.** ADR-056 §1 names the group commitment as "the hash of the signed group spec" and gives no formula. A commitment cannot change once groups exist, because the chain keys the group record by it. So the formula is fixed here, before any group is placed.

**Formula.** Every field has a fixed width, and the replica order is significant:

```
group_commitment = SHA-256( DOMAIN || N || H_1 || ... || H_N )

DOMAIN = the ASCII bytes of "openinfra-replica-group-v1" followed by one 0x00 byte (27 bytes)
N      = one byte, the replica count, 1 <= N <= 8 (ADR-038 Amendment 1's bound)
H_i    = the v2 spec hash of replica i, 32 bytes:
         SHA-256( "openinfra-spec-v2\0" || spec_bytes_i ), as the spec-v2 commitment defines it
```

**Test vectors.** Each replica's spec hash in these vectors is 32 bytes of one value, which is for checking the formula, not a real spec:

| Input (H_1, H_2) | group_commitment (hex) |
|---|---|
| one replica, H_1 = 0x11 × 32 | `939b524fa2dacf3cdfdde05624c854973febec7010bc54d47e562778aca67c89` |
| two replicas, H_1 = 0x11 × 32, H_2 = 0x22 × 32 | `9ebb5e8869187db34ee6b00ca557c531ec4bc24513d4303418316e4229573110` |
| the same two, swapped | `7928b47ad6cf979469ac4f81cdcfacb8749062b2029c17e19d3b1892733a23fa` |

They were computed with an independent SHA-256 implementation. The Go client checks them in `TestGroupCommitmentMatchesTheIndependentVectors`, so another language can check its own implementation against the same bytes.

**What identifies a replica today.** A replica is identified by its workload id and its spec hash. Two replicas with the same spec would hash to the same workload hash, and the chain refuses that group, so the client gives each replica its own workload id and salt. The `replica_group_id` and `replica_index` fields proposed in §1 are not in `WorkloadDefinition` yet.

**The group id is chosen before the group, not derived from it.** The commitment is computed from the replicas' spec hashes, so it cannot also be the `replica_group_id` that §1 places inside each replica's definition: that would be a circle. `replica_group_id` is a value the tenant picks before placing the group (random, 16 or 32 bytes). When `replica_group_id` and `replica_index` are added to `WorkloadDefinition`, each H_i covers them, and the commitment formula above does NOT change. Groups already on chain stay keyed as they are.

**A group is named outside the chain by (genesis, consumer, commitment).** Another account can store the same 32 bytes as its own commitment, so the commitment alone never names a group.

**The commitment is not a seed.** The tenant chooses the salts, so it can try many commitments until it likes one. Nothing may use the commitment as a seed for placement or for choosing a witness. §2's "a deterministic function of the group commitment" is corrected by this amendment: the chain does not derive placement from the commitment today (it excludes the providers already chosen), and it must not start to.

**What the chain checks and does not check.** The pallet does not recompute the commitment. It stores the group under (consumer, commitment) and refuses a repeat with different arguments. So a client that computed the commitment differently would still place replicas, but it would not get the idempotency it expects. Two open points for the reviewer: a group needs as many distinct eligible providers as it has replicas, and the pallet refuses a group that does not have them. That refusal is a runtime error, which a client sees only as a timeout while it waits for the group record, unless it reads the dispatch result.

**Fees.** A transaction fee is charged on top of the scheduling deposit, which is held per lease (10 plus 1 per started 100 bytes of the delivery argument, per replica). The client shows the deposit and the free balance before it signs, and says that the fee is added and not shown, because it does not compute the fee.
