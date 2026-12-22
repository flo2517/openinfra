# ADR-043: Control-Plane-optional end state — the Control Plane becomes an untrusted, replaceable Portal

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« ok pour moi »* — after
reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted as
written: this settles Open questions 1 and 2 in the direction the Decision already takes (the kill
test is the definition of done; Agent chain access moves to Stage 1). Open questions 3–5 remain
open and are answered by the owner or by the gate ADRs they concern.

This ADR authorizes no implementation by itself; like ADR-012, it is a roadmap decision that
changes what the gate ADRs must aim for. Each gate in §5 still needs its own accepted ADR before
any code lands.

**Amendment 1 (Accepted, 2026-12-21).** The destinations of §3's *Lease lifecycle* and *Provider join*
rows are fixed by ADR-045 Amendment 2 and ADR-049 Amendment 3 (signed lease transitions;
`Registered → Verified` by governance). It is recorded at the end of this document.

**Origin.** Written in response to the repository owner's question of 2026-12-08, while reviewing
the open decentralization ADRs (040, 041, 042): *« le but final c'est de plus avoir de control plane
non ? comment faudrait faire ? »*. Read against the repository, the answer was "that is the intent,
but nothing in the repository says so": ADR-012 reduces the Control Plane's *trust* stage by stage
but never removes the Control Plane from any required path. This document writes the end state down
so the gate ADRs can be judged against it.

**Numbering note.** `043` is kept as the final number. `039` was the highest number on `main`, and
`040`, `041`, `042` had already been submitted as open proposal PRs (#220, #219, #221) before this
one. ADR-012's Consequences assign numbers *"strictly in submission order"*, so accepting this ADR
first does not take `040` away from the earlier submissions. This ADR fills no
reservation in ADR-012 §6's gate table; it **amends ADR-012** (§1 vocabulary, §5 staging, §6 gates)
and says so explicitly where it does.

## Context

### What ADR-012 says, and what it does not

ADR-012 (Accepted) stages decentralization as: Stage 1 decentralizes *authority* (v3.0), Stage 2
removes the Control Plane from the *packet path* (v4.0), Stage 3 removes it from *discovery* (v5.0),
Stage 4 makes the network verifiable and self-healing (v6.0). Its role table defines the target for
a Control Plane replica as *"Stage 1+: one candidate view, reconciled against finalized chain
facts"* (ADR-012 §2). At no stage does a provider join, a workload submission, or a deployment
become possible **without** a Control Plane process. The Control Plane is made plural and
less trusted; it is never made optional.

The consequence is visible in the open proposals:

- **ADR-038** (Accepted, in implementation — PR #218, slice 1b on its branch) already moved the
  *decision* of which provider runs a workload on-chain, and made `schedule_workload`
  permissionless. Its §6 is explicit that the Control Plane still *transports* the decision to the
  Agent (`DeployRequest` over gRPC/mTLS), and that closing the gap between "chain decided P" and
  "the Control Plane dispatched to P" needs the Agent to verify independently — *"ADR-020's job, not
  this one."*
- **ADR-040** (Proposed, #220) makes the Control Plane plural: per-replica keys and CAs, an
  operator-configured peer set, a shared PostgreSQL. It is careful and consistent with ADR-012 —
  and it is a substantial investment in a component the owner wants gone.
- **ADR-041** (Proposed, #219) moves adjudication origins to a validator quorum, but keeps
  `RegistrationOrigin`, `AnnounceOrigin`, `LeaseOrigin`, `RewardOrigin` and `ChallengeOrigin` as
  Control-Plane-held `EnsureRoot` paths.
- **ADR-042** (Proposed, #221) already carries an owner ruling (*« je veux que ce soit
  décentralisé »*) forbidding the Control Plane on the tenant's Kubernetes-API packet path.

Without a stated end state, each gate ADR is free to answer "what is the smallest step from today",
and the sum of those steps is a better-replicated Control Plane rather than no Control Plane.

### What the Control Plane does today, read from source

| Role | Where it lives today | Why it is central |
|---|---|---|
| Provider join (identity ceremony) | `ControlPlaneService.BeginJoin`/`CompleteJoin`, `internal/providerjoin`, `blockchainbridge/registrar.go` (`register_provider_for`, sudo-wrapped `set_status`) | `RegistrationOrigin`/`StatusOrigin = EnsureRoot` (`blockchain/runtime/src/lib.rs:377-378`) |
| Offer announcement | `internal/resourcemarket/reconciler.go`, `blockchainbridge/resourcemarket.go` | `AnnounceOrigin = EnsureRoot` (`:395`) |
| Liveness | `ReportHeartbeat`, Redis | Only the Control Plane sees heartbeats |
| Workload submission | `SubmitWorkload`/`GetWorkload`/`StopWorkload`, `internal/workloadapi`, `cmd/workloadctl` | The tenant has no on-chain identity (ADR-012 §1; restated in ADR-029's Context) |
| Scheduling | `internal/scheduler` → on-chain `pallet-scheduling` (ADR-038) | Being removed by ADR-038 |
| Lease lifecycle | `internal/orchestrator`, bridge | `LeaseOrigin = EnsureRoot` (`:437`) |
| **Deployment dispatch** | `ProviderAgentService.Deploy`/`Stop` pushed by `internal/orchestrator` | The Agent never talks to chain (`AGENTS.md:15`), so it can only learn what to run from the Control Plane |
| State of record | PostgreSQL (`AGENTS.md`: "PostgreSQL is authoritative off-chain") + the signed event log (ADR-039) | Single writer, single operator |
| Transport security | mTLS with a Control-Plane-operated CA (ADR-027 §1) | The CA is the root of Agent identity on the wire |
| Private networking | `internal/wireguard` (ADR-010) | Control Plane configures peers and sits on the overlay path |
| Availability challenges | bridge, `ChallengeOrigin = EnsureRoot` (`:467`) | Round issuance is a root act |
| Rewards | bridge, `RewardOrigin = EnsureRoot` (`:458`) | Reward accrual is a root act |
| Metering | `internal/metering`, `GetUsageSummary` | Usage is collected by the Control Plane |
| Dashboard / frontend | `internal/dashboard`; content-addressed release path (ADR-037) | Served by the Control Plane |
| Tenant login | `internal/walletlogin` (ADR-014), `internal/userauth` | Session issued by the Control Plane |
| OpenStack API | `internal/openstackapi` (ADR-031) | Hosted by the Control Plane |
| Governance / upgrades | `pallet_sudo` held by the bridge account (`:316-317`) | One key |

Two facts constrain any end state and are easy to miss:

1. **The chain is effectively feeless today.** ADR-032 §1 deliberately did not wire
   `pallet-transaction-payment` (confirmed: neither `blockchain/runtime/src/lib.rs` nor its
   `Cargo.toml` references it), reasoning from a chain where the bridge was the only signer. Network
   Validators (ADR-011) now sign their own extrinsics too, still without fees, but they are bonded
   and few. A network where Agents, tenants and relayers sign their own extrinsics needs a spam and
   weight-exhaustion defense that does not exist yet. ADR-038's threat model relies on "the standard
   Substrate transaction-fee/weight-limit defense" for permissionless `schedule_workload`; weight
   limits bound a block, they do not price access to it.
2. **Tenants already hold keys, but have no on-chain identity bound to a workload.** ADR-014 logs
   tenants in with an Ed25519/Sr25519 signature, and ADR-029's escrow `payer` is a signed account,
   but `SubmitWorkload` is an off-chain call and the lease's consumer is recorded by the bridge.

## Decision

### 1. The end state: a Control-Plane-optional network

The end state of the decentralization roadmap is a network in which **no Control Plane is
required**. Whatever remains of today's Control Plane must satisfy three properties:

1. **No authority.** It holds no origin, no key and no credential whose compromise can change a
   consensus fact, misdirect a workload, or move funds. Every act it performs is either a relay of
   something signed by someone else, or a computation anyone can reproduce from finalized chain
   state.
2. **No state of record.** Everything it stores is reconstructible from finalized chain state, the
   signed event log (ADR-039), and data the tenant or provider holds. Losing every instance loses
   convenience, not facts.
3. **Not on any required path.** For every flow a tenant, provider or validator needs, there is a
   documented path that involves no Control Plane process at all.

**Vocabulary (amends ADR-012 §1).** The component that remains is called a **Portal**: an optional,
untrusted service that anyone may run, offering API translation (REST, OpenStack, the dashboard),
indexing and caching of chain and event-log data, and relaying of extrinsics *signed by their
owners*. The name is chosen to stay distinct from ADR-012's **Gateway node** (public packet ingress,
#54). A Portal:

- **may** translate, index, cache, serve content-addressed assets, and relay signed extrinsics;
- **may never** sign on behalf of a tenant or provider (no custody), be the sole source of any fact,
  hold an origin, or sit on a tenant's packet path (the last point generalizes ADR-042's owner
  ruling from the Kubernetes API to every tenant data path).

"Control Plane" remains the correct name for today's component until the end state is reached; the
rename is a description of the destination, not a code change.

### 2. The definition of done: the Control-Plane-kill test

The end state is reached when the following test passes on a network with at least `MinQuorum`
independent Network Validators and no Control Plane or Portal process running anywhere:

| # | Flow | Passes when |
|---|---|---|
| K1 | Provider join | A new provider registers, bonds, announces an offer and becomes `Active` using only its own key and a chain node |
| K2 | Workload submission | A tenant with a wallet and a chain node submits a workload and funds its escrow |
| K3 | Scheduling | The workload is scheduled by `pallet-scheduling` (ADR-038) |
| K4 | Deployment | The chosen Agent deploys it and reports `RUNNING` only after finalized lease confirmation (`AGENTS.md`'s existing finality rule) |
| K5 | Running and stop | Running workloads keep running; the tenant can stop one |
| K6 | Availability and rewards | Challenges are issued, proofs submitted, reputation updated and rewards accrued |
| K7 | Settlement | Escrow settles to the provider |
| K8 | Private networking | Two workloads of one tenant network reach each other ([ADR-065](065-p2p-wireguard-mesh.md) §1; this row first read "of the same lease", which a one-workload lease cannot satisfy) |
| K9 | Observation | Any party can reconstruct the current state of every workload it is entitled to see |

Each stage's exit criteria (§6) name which rows must pass. A partial result is reported row by row,
never as a single pass/fail — the same degraded-reporting rule as `AGENTS.md`.

### 3. Destination of every Control Plane role

| Role | Destination | Mechanism (direction only; the gate ADR settles details) | Gate | Kill-test row |
|---|---|---|---|---|
| Provider join | Agent, on-chain | The Agent submits its own `register_provider`, bond and self-service activation (ADR-041 §3's bond-gated `activate()`); `register_provider_for` stays as a Portal convenience | ADR-041 + Agent chain access (§4) | K1 |
| Offer announcement | Agent, on-chain | Self-service `announce_offer` already exists; `declare_offer_attributes` (ADR-038 §4) lands with PR #218 | Agent chain access | K1 |
| Liveness | Network Validators | Heartbeats stop being an authority input; liveness is what validator challenges measure (ADR-011) | ADR-041 follow-up (§5 below) | K6 |
| Workload submission | Tenant, on-chain + off-chain | The tenant signs a scheduling request carrying a commitment to the workload spec; the spec itself never goes on-chain (ADR-012 §3) | Tenant identity and spec delivery (§4) | K2 |
| Scheduling | On-chain | `pallet-scheduling` | ADR-038 (Accepted) | K3 |
| Lease lifecycle | On-chain, signed by the parties | Transitions authorized by the tenant's or provider's own signature instead of `LeaseOrigin = EnsureRoot`; timeouts permissionless (ADR-038's `abandon_unstarted_lease` pattern) | Agent chain access + tenant identity | K3–K5 |
| **Deployment dispatch** | **Agent pulls from chain** | §4 | Agent chain access | K4 |
| State of record | Chain + signed event log | PostgreSQL becomes an **index** any Portal can rebuild; ADR-039's log, signed by Agents and tenants rather than by a Control Plane, is what Portals index | ADR-039 (Accepted) + this ADR | K9 |
| Transport security | On-chain identity keys | Peers authenticate each other with the keys registered on-chain (Noise/libp2p-style), not with a Control-Plane CA (ADR-027) | ADR-020's mesh gate | K4, K8 |
| Private networking | P2P mesh | Lease-gated mesh, peer keys published on-chain | ADR-020 (v4.0) | K8 |
| Availability challenges | On-chain randomness + validators | Rounds derived from on-chain randomness each epoch, issued without a root call | ADR-041 amendment or follow-up | K6 |
| Rewards | On-chain, derived | Rewards computed from validator-attested scores, not accrued by a root call | ADR-041 amendment or follow-up | K6 |
| Metering | Agent-signed, validator-checked | Usage reports signed by the Agent, sampled by validators, settled by escrow (ADR-029) | ADR-029 follow-up | K7 |
| Dashboard / frontend | Content-addressed | ADR-037's release path, reading the chain through a light client in the browser | ADR-037 (Accepted) | K9 |
| Tenant login | Wallet | The tenant's wallet signs directly; Portal sessions become optional convenience | none | K2 |
| OpenStack API | Portal | A stateless translator that builds extrinsics for the tenant to sign | ADR-031 follow-up | — |
| Governance / upgrades | Validator quorum + timelock | ADR-041 | ADR-041 | — |

### 4. The pivot: from push dispatch to pull dispatch

Every row above depends on one change more than any other: **the Agent learns what to run from the
chain, not from the Control Plane.**

- **The Agent reads finalized chain state itself**, through an embedded light client that verifies
  GRANDPA finality proofs, not through a trusted RPC endpoint (a trusted endpoint would just move the
  Control Plane's authority to whoever runs that endpoint). It watches `pallet-scheduling` and
  `pallet-lease` for leases naming its own account.
- **The workload spec is delivered off-chain and checked against an on-chain commitment.** The
  scheduling request carries a hash of the spec; the spec body (image digest, resources, environment)
  is encrypted to the chosen provider's key and delivered either directly by the tenant to the Agent
  (whose address and key it reads from the chain) or through content-addressed storage. The Agent
  refuses any spec whose hash does not match the finalized commitment. Secrets travel the same way
  and never touch the chain or a shared replica in plaintext (ADR-012 §3).
- **The Agent writes its own acknowledgements.** Deployment confirmation, stop, and failure become
  extrinsics signed by the provider's key, which is what lets the chain — not a Control Plane — be
  the place where `RUNNING` is recorded.
- **Undeliverable specs fail closed.** If the tenant never delivers the spec, ADR-038's
  permissionless `abandon_unstarted_lease` and deployment timeout already release the capacity; no
  Control Plane is needed to notice.

This lifts `AGENTS.md`'s "direct Agent-to-chain access" prohibition. Today that prohibition is tied
to the ADR-020 gate (P2P mesh and DHT discovery, Stages 2–3). **This ADR amends ADR-012 §6 to split
it**: Agent chain access and pull dispatch get their own gate in **Stage 1**, because they are the
prerequisite for removing the Control Plane from authority, not a by-product of the mesh.

### 5. Gates this ADR adds or reshapes (amends ADR-012 §6)

Numbers are assigned at acceptance per ADR-012's policy; the gates are named here, not numbered.

| Gate | Stage | Lifts | Must settle |
|---|---|---|---|
| **Agent chain access and pull dispatch** (split out of ADR-020) | 1 | "direct Agent-to-chain access" | light-client choice and finality verification; which pallets the Agent reads and which extrinsics it signs; how the Agent pays for or is exempted from fees; push/pull dual mode during transition (§7) |
| **Tenant on-chain identity and workload-spec delivery** | 1 | none (new mechanism) | binding a tenant account to a lease; the spec commitment format; encryption to the provider key; delivery channels and their failure modes; erasure (ADR-012 §4) |
| **Transaction fees and anti-spam for a multi-signer chain** | 1 | ADR-032's feeless assumption | fee or deposit model; who pays an Agent's acknowledgements; interaction with ADR-032's tip extension and ADR-030's protocol fee |
| **Validator-driven challenges and derived rewards** | 1 | `ChallengeOrigin`/`RewardOrigin = EnsureRoot` | on-chain round randomness; reward derivation from attested scores. Preferably settled by amending ADR-041 rather than as a separate document |
| **ADR-020 — P2P mesh and DHT discovery** (narrowed) | 2–3 | Control-Plane-mediated WireGuard key exchange | unchanged from ADR-012 §6, minus Agent chain access |

### 6. Revised staging (amends ADR-012 §5)

The stage order is unchanged; what each stage must achieve is sharpened so that the stages add up
to the kill test.

- **Stage 1 (v3.0) — the Control Plane loses all authority.** Exit criteria add: no `EnsureRoot`
  origin is held by the Control Plane outside ADR-041's bounded emergency set; Agents act on
  finalized chain state rather than on Control Plane instructions; tenants sign their own workload
  requests. Kill-test rows **K1–K7 and K9** pass, with a Control Plane still providing private
  networking.
- **Stage 2 (v4.0) — the Control Plane leaves the packet path.** Unchanged from ADR-012. Row **K8**
  passes. At this point the full kill test passes: the Control Plane has become a Portal.
- **Stage 3 (v5.0) — discovery and storage.** Unchanged. It removes the last convenience a Portal
  provides by default (provider discovery by registry query), and makes spec delivery through
  content-addressed storage a first-class path.
- **Stage 4 (v6.0) — verifiable and self-healing.** Unchanged.

### 7. Transition and rollback (ADR-012 §7)

- **Dual mode for one release.** During the pull-dispatch transition, an Agent accepts a pushed
  `DeployRequest` only if it matches a finalized lease naming that Agent — which is strictly safer
  than today, since it closes the gap ADR-038 §6 leaves open — and also acts on pulled leases. Both
  paths are idempotent on `lease_id`, so a workload seen by both is deployed once.
- **The Control Plane keeps working as a Portal throughout.** Every step converts one of its
  authorities into a convenience; none requires switching it off. Rolling back a step means
  re-enabling the convenience path, never re-granting an authority that has been removed from the
  runtime.
- **PostgreSQL deprecation changes destination.** ADR-039 §12 deprecates PostgreSQL's authority once
  its SLOs are met. Under this ADR, what PostgreSQL becomes afterwards is an index any Portal may
  rebuild from chain and event log — not a replicated authority shared by several Control Planes.

### 8. What can never be removed, stated honestly

- **Bootstrap.** A new Agent or tenant still needs one reachable chain peer to start its light
  client; the boot-node list is a configuration trust anchor, like ADR-037's release key.
- **Liveness cannot be proved on-chain.** It is measured by independent validators (ADR-011);
  below `MinQuorum` validators, liveness-dependent rows of the kill test fail, and must be reported
  as failing, not as passing with a fallback.
- **Non-custodial means unrecoverable.** A tenant who loses its key loses its encrypted specs and
  secrets (ADR-012 §4: no escrow, no backdoor). A Portal may offer custody as a convenience only if
  the tenant opts in knowingly and the protocol never requires it.
- **Operator collusion** is unchanged (ADR-012 §2).

## Threat model

New exposure this end state creates, beyond ADR-012 §2:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Agent eclipse (Agent connected only to malicious chain peers) | Agent deploys on a forged lease or misses a real one | Light client verifying GRANDPA finality; multiple boot peers; never trust an RPC endpoint's word |
| Spam once many accounts sign | Block space exhausted, lease requests crowded out | Fee/deposit gate (§5); per-account bounded pending requests |
| Spec withheld or corrupted by the tenant | Provider capacity reserved for nothing | Hash commitment checked before deploy; permissionless abandon and timeout (ADR-038) |
| Provider sees the lease and refuses to deploy | Tenant service denied | Existing deployment timeout, rescheduling (ADR-038 / #62), slashing (ADR-036) |
| Malicious Portal shows the tenant a different request than it asks it to sign | Tenant signs an unintended workload | Wallet displays the decoded call and spec hash; a Portal never signs; tenants can bypass Portals entirely |
| Spec confidentiality from the chosen provider | Provider reads the tenant's spec and secrets | Unchanged from today (the provider runs the workload); closed only by Stage 4's TEE work |

## Tests required

This ADR changes no code. The follow-up gate ADRs inherit these requirements:

1. **The kill test (§2) exists as an E2E suite** under `tests/e2e/suites/`, started with no Control
   Plane container, reporting each row K1–K9 separately. Each stage's exit is the rows §6 names.
2. **A no-authority check**: a test that enumerates the runtime's `EnsureRoot` origins and fails if
   any one outside the bounded emergency set is still satisfied by the bridge account after the
   Stage 1 migrations.
3. **Pull/push equivalence during transition**: the same lease delivered by push and by pull is
   deployed exactly once; a pushed `DeployRequest` with no matching finalized lease is refused.
4. **Index reconstruction**: a Portal's PostgreSQL index, dropped and rebuilt from chain and event
   log, yields the same workload states.

## Out of scope

- The mechanism of any gate in §5 (light client choice, fee model, encryption scheme, delivery
  protocol). Each is its own ADR.
- Token economics and pricing.
- Replacing Substrate, or the chain's consensus (ADR-009 governs the testnet).
- Renaming code, packages or binaries. "Portal" names the destination.
- Amending ADR-038, ADR-039, ADR-040, ADR-041 or ADR-042. This ADR states the direction they are
  judged against; any amendment to them is made in their own documents.

## Consequences

- The roadmap gains a measurable destination: the kill test. "More decentralized" becomes "which
  rows pass".
- **ADR-038** (Accepted) is aligned as-is; pull dispatch completes its §6 by letting the Agent check
  the decision itself.
- **ADR-039** (Accepted) is aligned; its signed event log becomes what Portals index rather than the
  coordination medium between Control Plane replicas.
- **ADR-041** (Proposed) is aligned, but under this ADR `RewardOrigin` and `ChallengeOrigin` must
  leave the Control Plane in Stage 1, which ADR-041 currently keeps as root-held operational paths.
- **ADR-040** (Proposed) is the most affected. Its replication machinery (per-replica CAs, peer set,
  shared PostgreSQL) makes the Control Plane more available, but none of it survives into the end
  state. Under this ADR, any Control Plane replication work must be justified as transitional and
  must add no new authority; the owner should decide whether ADR-040 is narrowed, deferred behind
  pull dispatch, or accepted as a bridge.
- **ADR-042** (Proposed) is aligned; its owner ruling is generalized to every tenant data path.
- **ADR-031 / v2.0 OpenStack** becomes a Portal function: the existing Control-Plane-hosted
  implementation is acceptable as one Portal, and future slices should not assume the API host holds
  authority.
- `AGENTS.md:15` ("The Provider Agent never talks directly to the blockchain in the MVP") and the
  "direct Agent-to-chain access" entry of its prohibited list are re-pointed, at acceptance, to the
  new Stage 1 gate (§5). `ROADMAP.md`'s v3.0 table gains the three new Stage 1 gates.
- The work order shifts toward the Agent and the tenant and away from the Control Plane.

## Open questions for the accepting reviewer

1. **Is the kill test (§2) the right definition of done**, and are K1–K9 the right rows?
2. **Should Agent chain access move to Stage 1** (§4–§5), splitting ADR-020, or stay with the mesh
   in Stage 2?
3. **What happens to ADR-040**: narrowed to what the transition needs, deferred until pull dispatch
   lands, or accepted unchanged as a bridge?
4. **Should Portals be allowed to offer opt-in custody** for tenants who do not want to manage keys,
   or should the protocol refuse custodial flows entirely?
5. **Should spec delivery be tenant-to-Agent direct first**, or content-addressed storage first
   (which pulls part of Stage 3's storage work forward)? *Answered by ADR-045 §4 (accepted): neither;
   untrusted mailboxes first, with direct delivery deferred to ADR-020 and content-addressed storage
   added later as another locator type.*

## Verification

Read in full for this document: `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`,
`AGENTS.md`, `ROADMAP.md`, and the proposal texts of ADR-040, ADR-041 and ADR-042 from their PR
branches. Read in part: ADR-038 §6, threat model and §8; ADR-039 status; the Decision sections of
ADR-010, 011, 013, 014, 027, 028, 029, 032 and 037. Checked against source: the `EnsureRoot`
origins at `blockchain/runtime/src/lib.rs:377-378,395,437,458,467,560,659,661,664,761` and
`pallet_sudo` at `:316-317`; the gRPC surfaces in
`protocol/proto/openinfra/controlplane/v1/control_plane.proto` and
`protocol/proto/openinfra/agent/v1/agent.proto`; the package list under `control-plane/internal/`
and `control-plane/cmd/`.

## Amendment 1: signed lease lifecycle and governed verification (Accepted, 2026-12-21)

Status: **accepted by Florian, 2026-12-21** (« ok » to the three recommendations of issue #337's
decision round, then « ok alors go »). This amendment edits no code and no other gate: it fixes the
destination of two rows of §3 that this ADR left as direction only, now that the gates they named
(ADR-044, ADR-045, ADR-049) are accepted.

- **Lease lifecycle (§3, kill tests K3 to K5).** The mechanism is ADR-045 Amendment 2: the provider
  activates its own lease, the consumer completes or disputes it, anyone expires it after the
  deadline, and the exit from a dispute is governance. `LeaseOrigin` is removed from the runtime,
  with no root arm kept.
- **Provider join (§3, kill test K1).** The `Registered → Verified` step is a governance act, not a
  Control Plane act: ADR-049 Amendment 3 puts it on a validator-quorum proposal now and names the
  validator attestation as the later replacement. The Control Plane signs no `Sudo` call after
  this, and the sudo key leaves the bridge for the independent emergency key (ADR-049 Amendment 2).
  The kill test K1 runner therefore includes the validators in the chain it keeps, and nothing else.
- **Stage 1 exit.** With these two and the already merged self-service registration and offer
  paths, the three transitional root origins this ADR §3 and ADR-049 §2 list (`RegistrationOrigin`,
  `AnnounceOrigin`, `LeaseOrigin`) are gone, and `StatusOrigin` is gone with them. What remains root
  is the bounded emergency set of §6, held by the emergency key and by no Portal.
- **Rollback (§7).** Unchanged in rule: re-enabling a convenience path at a Portal or an Agent, never
  re-granting an authority removed from the runtime. The one-release root arms ADR-049 §8 keeps on
  the migrated origins are the only exception, and they are held by the emergency key.
