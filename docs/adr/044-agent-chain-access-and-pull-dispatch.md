# ADR-044: Agent chain access and pull dispatch

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« OK for ADR-044 »* —
after reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted
as written, which settles Open questions 1–3 in its direction: the embedded light client is the
default and a full node is optional (§1); `MaxFinalityLag` starts at 20 blocks and is tuned at
implementation (§5); Phase A ships before #229, with its residual named (§3). Open question 4 (the
shape of Phase B failure reporting) is left to the implementation, as §2 already says. Nothing here
is implemented by this document; issue #228 carries the implementation.

**Licence amendment (2026-12-08).** smoldot and smoldot-light (§1) are licensed
`GPL-3.0-or-later WITH Classpath-exception-2.0`. Every other component of this repository is
permissive (`blockchain/` is Apache-2.0), and the Phase A design (PR #243, open question OQ1) raised
this as an owner decision. The repository owner accepted it explicitly, in-session on 2026-12-08:
*« Yes, accept GPL+CE »*.

The obligations, stated so that implementations don't rediscover them:
- smoldot stays an **unmodified crates.io dependency** of `provider-agent`, pinned in `Cargo.lock`.
- The Classpath exception lets the Agent's own code keep its own licence when linked with smoldot.
- Any distributed Agent binary or image ships the GPL-3.0 text with the exception, names the exact
  smoldot and smoldot-light versions, and makes their Corresponding Source available (GPL-3.0 §6).
- Modifying smoldot itself, or adding another GPL dependency anywhere, needs a new owner decision.
  This acceptance does not extend to them.

**Amendment 8 (Accepted, 2026-12-24)** says what `chain_mode: off` does: no offer and no new workload (see
"Amendment 8" below).

**Amendment 7 (Accepted, 2026-12-24)** adds `remove_offer` to the Agent's write set, signed only while the operator
has paused the Agent (see "Amendment 7" below).

**Amendment 6 (Accepted, 2026-12-22)** reads the "stopped" and "failed" acknowledgement criterion as what exists
and names the failure-after-confirmation gap as open (see "Amendment 6" below).

**Amendment 2 (Accepted, 2026-12-19)** sets the rollout end state, `pull` as the default, behind exit criteria
(see "Amendment 2" below). The repository owner accepted it explicitly, in-session on 2026-12-19: *« Oui »*, to the
question whether Agents run in `pull` by default.

**Amendment 1 (Accepted, 2026-12-09).** A fresh chain can never activate a provider: ADR-036 §1
gates `Verified → Active` on a self-service bond, and nothing in the system ever placed one (found
while diagnosing the dev-stack join timeout, PR #303). Amendment 1 below closes the gap by adding
`bond_stake` to the Agent's write set and naming a dev-only funding step. The repository owner chose
this direction explicitly, in-session on 2026-12-09, from the options "Agent-signed bond plus a dev
funding script", "dev script only" and "no bond in dev": *« Agent + script dev »*.

This is the ADR that ADR-043 §5 names as the Stage 1 gate **"Agent chain access and pull
dispatch"**, split out of ADR-012 §6's ADR-020 reservation. It lifts `AGENTS.md`'s "direct
Agent-to-chain access" prohibition, and only for the scope defined below.

**Numbering note.** `044` is the next number in submission order after ADR-043 (PR #227). This
branch is stacked on PR #227's branch because it cites ADR-043 throughout; it should be merged after
#227.

## Context

### Why this gate comes first

ADR-043 (Accepted) fixes the end state: no Control Plane is required. Its §4 names one change as
the pivot every other row depends on: **the Agent learns what to run from the chain, not from the
Control Plane.** Until that holds, every other decentralization step leaves the Control Plane as
the only channel through which a provider learns what work it has, so it stays the authority in
practice whatever the runtime's origins say.

ADR-038 §6 states the gap precisely. Once `schedule_workload` finalizes and names provider P, *"the
Control Plane's orchestrator still relays a `DeployRequest` to P's Agent over the existing
gRPC/mTLS channel"*, and *"a Control Plane that is compromised between reading the finalized
decision and dispatching the `DeployRequest` can, in principle, dispatch to the wrong provider (or a
right provider with a tampered `Image`/resource spec)"*. ADR-038 deliberately did not close this,
because doing so needs Agent chain access, which it calls *"ADR-020's job, not this one."* This is
that job.

### What already exists and makes this smaller than it looks

Read from source:

- **The provider's chain account is the Agent's identity key.** The Agent holds an Ed25519
  `SigningKey` (`provider-agent/crates/agent-core/src/identity.rs:3,21-22`), and the bridge
  registers the provider on-chain under that 32-byte public key
  (`control-plane/internal/blockchainbridge/registrar.go:98,387,393`: `EnsureActive(ctx, provider
  [ed25519.PublicKeySize]byte)`). The Agent can already sign for its own provider account: no new key
  and no new registration are needed.
- **The lease already commits to the workload.** `pallet-lease`'s `Lease` stores `provider`,
  `consumer`, `resource_hash: [u8; 32]`, `start`, `end`, `state`
  (`blockchain/pallets/lease/src/lib.rs:63-70`). Both lease paths fill `resource_hash` with the same
  value: the off-chain path via `canonicalResourceHash(item.Definition, item.Image)`
  (`control-plane/internal/orchestrator/worker.go:281,308`), and the on-chain path because
  `schedule_workload` passes its `workload_id_hash` (the same function, per ADR-038 §2) to
  `LeaseCreator::create_lease` as `resource_hash` (slice 1b branch,
  `blockchain/pallets/scheduling/src/lib.rs:613-619`). The function is
  `sha256("openinfra-resource-v1\0" || definition || 0x00 || image)`, where `definition` is the
  protobuf-encoded `WorkloadDefinition` (`worker.go:807-816`).
- **The scheduling record names the provider.** `pallet-scheduling` stores
  `ScheduledLeases: lease_id → SchedulingRecord { workload_id_hash, provider, cpu, ram, storage,
  scheduled_at }` and emits `WorkloadScheduled { who, workload_id_hash, lease_id, provider,
  total_bps }` (slice 1b, `:326-333,393-394,445-451`).
- **Deployment confirmation is root-gated only because the Agent cannot sign.**
  `confirm_deployed(origin, lease_id)` requires `T::SchedulingModeOrigin` (root), and its own doc
  comment explains why: *"no chain-side deploy-confirmation signal exists today (the Agent never
  talks to the chain), so the marker is a root-gated report"* (slice 1b, `:415-425,688-699`).
- **The node already serves light clients.** The node wires GRANDPA warp-sync proofs
  (`blockchain/node/src/service.rs:153,168`: `warp_proof::NetworkProvider`,
  `WarpSyncConfig::WithProvider`), which is what an embedded light client needs to sync to a
  finalized head without trusting the peer that serves it.
- **The provider account exists on-chain.** Activation is bond-gated (ADR-036 §1), so an `Active`
  provider's account holds a reserved balance and passes the runtime's nonce/existence checks for
  signed extrinsics.

### What the Agent receives today

`DeployRequest` carries `workload_id`, `lease_id`, `image`, `limits`, `lease_end`, `runtime`, `vm`,
`volumes` and `security_context` (`protocol/proto/openinfra/agent/v1/agent.proto:82-97`). It does **not** carry the encoded
`WorkloadDefinition`, so even with chain access an Agent could not recompute `resource_hash` today.
The Agent's `deploy` handler checks only ADR-028's disconnected-mode gate before handing the request
to the executor (`provider-agent/crates/agent-api/src/lib.rs:435-470`).

## Decision

### 1. Chain source: an embedded light client, never a trusted RPC endpoint

The Agent reads chain state through an **embedded light client** (smoldot-light, Rust, embeddable in
the Agent's Tokio runtime) that warp-syncs with GRANDPA finality proofs from the configured boot
peers and verifies every storage read against a finalized block's state root.

Allowed chain sources, in order:

1. **Embedded light client (default).** Configured with the chain spec and a boot-node list. The
   boot-node list is a configuration trust anchor for *reachability only*: a malicious boot node can
   withhold blocks, but cannot forge finality, because GRANDPA justifications are verified against
   the authority set.
2. **The operator's own full node**, over loopback or a local socket. The operator trusts its own
   node; this adds no third party.

**Not allowed: a remote RPC endpoint run by someone else**, including a Portal or the Control Plane.
Trusting one would move the Control Plane's authority to whoever runs the endpoint, which is exactly
what ADR-043 forbids. A remote RPC is not a supported configuration, in development or in release.

**Runtime compatibility.** The Agent encodes calls and decodes storage from runtime metadata
generated at build time. It reads the finalized runtime's `spec_version` and refuses to act
(reporting degraded, never silently continuing) outside the runtime versions it was built for: the same exact-match
rule the Control Plane's bridge already applies with `supportedSpecVersion`/`supportedTransactionVersion`
(`control-plane/internal/blockchainbridge/networkvalidatorregistrar.go:243`). Issue #122's drift guard is extended to
the Agent.

### 2. What the Agent reads and what it writes

**Reads (finalized state only, never best-block):**

| Storage | Used for |
|---|---|
| `pallet-lease::Leases[lease_id]` | provider, consumer, `resource_hash`, `start`/`end`, `state` |
| `pallet-scheduling::NextLeaseId` (Amendment 12) | how far to read `ScheduledLeases` by number |
| `pallet-scheduling::ScheduledLeases[lease_id]` | committed `cpu`/`ram`/`storage` for on-chain-scheduled leases |
| `pallet-scheduling::DeployConfirmations[lease_id]` | whether a confirmation was already recorded |
| `pallet-scheduling` `WorkloadScheduled` events (Phase B) | discovering new leases naming this provider |
| `pallet-provider-registry` status of its own account | refusing new work when not `Active` |

**Writes (extrinsics signed with the provider key, only for leases naming this provider):**

| Call | Phase | Replaces |
|---|---|---|
| `confirm_deployed_by_provider(lease_id)` (new, `pallet-scheduling`) | A | the root-gated `confirm_deployed`, kept for one release |
| a provider-signed failure report on an unconfirmed lease, releasing capacity (shape settled at implementation; may reuse `abandon_unstarted_lease`'s release path) | B | the Control Plane's `MarkFailed` → `abandon_unstarted_lease` path |

`confirm_deployed_by_provider` is `ensure_signed` and requires `caller ==
ScheduledLeases[lease_id].provider`. It writes the same `DeployConfirmations` marker and the same
`DeployConfirmed` event, so every existing reader keeps working. It is idempotent: a second call for
a confirmed lease is a no-op. The Agent's write set is bounded by the number of leases it holds, so
the Agent is not a spam vector. Who pays for these extrinsics is #230's decision (§7).

### 3. Phase A — verify before deploy (needs only this ADR)

The Control Plane still pushes `DeployRequest`. The Agent stops trusting it: **a pushed request is
executed only if it matches a finalized lease naming this Agent.**

- **Protocol change.** `DeployRequest` gains one additive field: `bytes workload_definition`, the
  exact encoded `WorkloadDefinition` bytes the Control Plane hashed. ADR-038 §6's planned
  `scheduling_block_hash` field lands in the same change. Consumer analysis per `AGENTS.md`: the Go
  orchestrator sets both, the Rust Agent reads both, `buf breaking` must pass (field additions only).
- **Checks, in order, before the executor is called:**
  1. `Leases[lease_id]` exists in finalized state, `provider` equals this Agent's account, the lease
     is in a state that authorizes deployment, and the current finalized block is before `end`;
  2. `sha256("openinfra-resource-v1\0" || workload_definition || 0x00 || image)` equals the lease's
     `resource_hash`. This binds the **image and the full definition** (requirements, constraints,
     profile, duration) to what the chain recorded;
  3. the `limits` the Agent will enforce are no larger than the definition's requirements and, for
     on-chain-scheduled leases, no larger than the `ScheduledLeases` committed capacity;
  4. the lease has no recorded confirmation for a different deployment of this Agent (restart
     safety: the Agent's local `sled` state maps `lease_id` to its container, ADR-028).
- **Any failed check is an explicit refusal** (`FAILED_PRECONDITION` with the check that failed),
  logged with `lease_id` and the check name and nothing secret. There is no silent fallback to
  trusting the push.
- **After `RUNNING` is confirmed locally**, the Agent submits `confirm_deployed_by_provider` itself.
  It keeps reporting to the Control Plane as today; the chain marker no longer depends on the Control
  Plane relaying it.

**What Phase A closes:** ADR-038 §6's "dispatch to the wrong provider" and "tampered image/resource
spec" cases, as far as the definition and image cover them. A compromised Control Plane can still
withhold a push (liveness, not integrity) and can still tamper with `DeployRequest` fields that are
**not** covered by the definition and image (`runtime`, `vm`, `volumes`, `security_context`). Those are
covered once #229 lands a commitment to the full spec; this ADR names the gap and does not paper over
it. *ADR-045 (accepted) closes it for tenant-signed workloads with the salted `openinfra-spec-v2`
commitment; custodial v1 workloads keep the residual until that path is retired.*

### 4. Phase B — pull dispatch

The Agent watches finalized `WorkloadScheduled` events (and, for the off-chain path, `Leases` entries)
naming its own account and starts the deployment itself.

- **The spec source becomes untrusted.** Because the lease commits to the definition and image, the
  Agent may fetch the definition bytes and image reference from **any** source: the tenant directly,
  a Portal, the Control Plane, or content-addressed storage. It verifies them with §3's check 2
  before use. Who delivers the rest of the spec (`runtime`, `vm`, `volumes`, `security_context`, and any
  secrets), and how it is encrypted to
  the provider, is #229's decision. Phase B for workloads that need secrets starts when #229 lands.
- **Push becomes optional.** A pushed `DeployRequest` and a pulled lease for the same `lease_id`
  lead to one deployment: the executor is idempotent on `lease_id` (§6).
- **Undeliverable specs fail closed.** If no spec arrives before ADR-038's `DeploymentTimeout`, the
  lease is abandoned through the existing permissionless path and its capacity released. No Control
  Plane has to notice.

### 5. Readiness gate: amends ADR-028's disconnected mode

ADR-028 §2 makes the Agent refuse new work when it has lost the Control Plane. Under this ADR, the
condition that matters for new work is whether the Agent has a fresh, finalized view of the chain.

- **Chain lag gate (new, both phases).** The Agent refuses new work while its finalized head is more
  than `MaxFinalityLag` blocks behind what its peers announce, or older than a wall-clock bound
  (proposed: 20 blocks, about 1 minute at 3-second blocks; tuned at implementation). Same posture as
  ADR-028: explicit refusal, never a silent timeout. `stop` stays exempt, as in ADR-028.
- **Phase A** keeps ADR-028's Control Plane gate, since the push still comes from the Control Plane.
- **Phase B** drops the Control Plane gate for the pull path: losing the Control Plane no longer
  stops a provider from taking work, which is the point.

### 6. Idempotency and restart

- `lease_id` is the idempotency key across push, pull, and restart. The Agent's local state records
  `lease_id → container` before the confirmation extrinsic is submitted.
- On restart, the Agent re-reads finalized state for every lease in its local state, resumes
  confirmations not yet recorded on-chain, and stops containers whose lease has reached `end` or a
  terminal state.
- The Agent acts only on **finalized** blocks, so a reorg cannot make it deploy on a lease that later
  disappears.

### 7. Fees, keys, and what stays out of this ADR

- **Fees.** The runtime has no `pallet-transaction-payment` (ADR-032 §1), so the Agent's extrinsics
  are feeless today. That is acceptable on the local testnet. **Pull dispatch must not be enabled on a
  public network before #230 decides fees and anti-spam.** Phase A's single, provider-scoped
  extrinsic per lease adds no meaningful spam surface.
- **Key reuse.** The Agent's identity key now also signs extrinsics. Substrate extrinsic signing
  payloads are SCALE-encoded and bound to the genesis hash and runtime version. The Agent's other
  signed messages use `openinfra-…-v1\0` domain prefixes, so a signature for one cannot be replayed as
  the other. Every new Agent-signed message must keep a domain prefix. Whether the chain account
  should be split from the Agent identity key is ADR-041's open question; this ADR does not change it.
- **Transport.** mTLS with the Control Plane CA (ADR-027) stays unchanged for the push path. Agent
  peer authentication without a Control Plane CA belongs to ADR-020's mesh gate.

### 8. Rollout and rollback (ADR-012 §7)

The Agent gains a `chain_mode` setting: `off` (today's behaviour), `verify` (Phase A), `pull`
(Phase B).

- Release N: `verify` available, default `off`; the runtime gains `confirm_deployed_by_provider`
  alongside the root-gated `confirm_deployed`.
- Release N+1: default `verify`. The root-gated `confirm_deployed` stays for one more release.
- `pull` is enabled per Agent once #229 delivers spec delivery for the workload classes it serves.
- **Rollback** is a configuration change back to the previous mode; no runtime authority is
  re-granted. The root-gated `confirm_deployed` is removed only after one full release in which no
  Agent in `verify` or `pull` relied on it.

## Amendment 1 — the Agent places its own bond (Accepted, 2026-12-09)

### The gap

ADR-036 §1 makes the provider bond self-service: `bond_stake` is `ensure_signed`, the bridge must
never front collateral, and `set_status(Active)` is refused (`InsufficientBondForActive`) until
`ProviderBonds[provider].stake >= MinProviderStake`. No production code path calls `bond_stake`. The
Control Plane can register and verify a provider, but never activate it, and on a fresh chain every
provider stays `Verified` forever. PR #303 makes this failure fast and explicit
(`FailedPrecondition`, typed `ErrActivationBondRequired`); this amendment decides who places the
bond.

### The rule

**1. The Agent's write set (§2) gains one call:**

| Call | Phase | Replaces |
|---|---|---|
| `pallet-provider-registry::bond_stake(amount)`, signed with the provider key | any `chain_mode` that can submit (see 3) | nothing: no path placed the bond before |

Only `bond_stake` is added. `unbond` and `withdraw_unbonded` stay **out** of the Agent's automatic
write set: releasing collateral is an operator decision, never a daemon reflex.

**2. When and how much.** The Agent bonds only when all of these hold, read from finalized state:
- its own account is registered (`Providers[self]` exists; `bond_stake` refuses otherwise);
- it has no bond, or its bond is below `MinProviderStake`;
- its free balance covers the bond amount plus the fee float ADR-046 §2 requires.

The amount is the operator-configured `chain.bond_amount`, which defaults to `MinProviderStake` and
must be at least that. The Agent never bonds more than configured and never tops up on its own
beyond reaching `MinProviderStake`. If the balance is short, the Agent reports a **degraded state**
naming the missing amount, retries on a bounded cadence, and never fails silently (ADR-046 §2's
operational-float rule applied to the bond).

**3. Two entry points, one submitter.**
- In `verify` and `pull` modes the Agent bonds automatically, through the same `agent-chain`
  submitter that signs its confirmations (light client, finalized nonce, mortal era).
- In any mode, including `off`, the operator can run a one-shot `agent-cli bond [--amount N]`
  that uses the same submitter. That keeps `off` mode's promise (no chain access by the daemon)
  while still letting its operator bond.

**4. The join flow.** The Control Plane registers and verifies (sudo, unchanged); the Agent bonds;
the Control Plane activates once it reads the finalized bond. On `FailedPrecondition` with the bond
reason, the Agent bonds (or reports degraded), then retries the join on a bounded backoff. The
Reconciler's activation retry (PR #303) completes it without a new join.

**5. Funding: production and dev differ, and the difference is explicit.**
- **Production.** The operator funds the provider account with OINF it obtained itself. How OINF is
  obtained is tokenomics, out of scope here. No Control Plane code path ever transfers funds to a
  provider: that would be fronting collateral, which ADR-036 §1 forbids.
- **Dev and E2E only.** A script, `deployments/scripts/fund-dev-providers.sh`, in the style of
  `bootstrap-network-validators.sh`, transfers `MinProviderStake` plus a fee float from the dev
  genesis account to each dev provider account. It refuses to run against any chain whose chain
  spec is not `openinfra-dev` or `openinfra-local`. This is not custody: the genesis account
  transfers its own funds, and the provider still bonds with its own key, so ADR-036 §1's
  self-service rule holds. The script lives in `deployments/`, never in a Control Plane binary.

**6. Fees (ADR-046).** `bond_stake` is not a duty in ADR-046 §2's table, so it pays its fee like any
signed call. The fee float in rule 2 covers it.

### Threat model additions

| Threat | Mitigation |
|---|---|
| Stolen Agent key bonds the whole balance | the Agent's bond amount is capped by `chain.bond_amount`; the key cannot unbond (rule 1), so funds stay reserved to the provider, not moved |
| Stolen Agent key unbonds and drains | `unbond`/`withdraw_unbonded` are outside the Agent's write set; an attacker with the raw key can still sign them, which is ADR-041's key-split question, unchanged here |
| Dev funding script run against a real network | refuses any chain spec other than `openinfra-dev` / `openinfra-local`; lives outside every binary |
| Bridge quietly funds providers in production | forbidden by rule 5; a review rule, and the funding path exists only as a dev script |

### Tests required (additions)

1. A registered, unbonded, funded provider: the Agent submits exactly one `bond_stake(MinProviderStake)`, and the Control Plane then activates it.
2. An already-bonded provider: no submission.
3. An under-funded provider: no submission, a degraded state naming the missing amount, bounded retries.
4. `chain.bond_amount` below `MinProviderStake`: a startup refusal.
5. `agent-cli bond` in `off` mode bonds without starting the daemon's chain loop.
6. The Agent never signs `unbond` or `withdraw_unbonded`.
7. `fund-dev-providers.sh` refuses a chain spec other than `openinfra-dev` / `openinfra-local`.
8. E2E: a fresh `make dev-up` stack plus the funding script reaches an `ACTIVE` provider with no manual step.


## Amendment 2 — rollout end state: `pull` as the default (Accepted, 2026-12-19)

### The gap

§8 stops at "release N+1: default `verify`" and says `pull` is enabled per Agent once #229 delivers
spec delivery. Both Phase A and Phase B are merged, #229's delivery path is merged (#296, #297, #302,
#307), and ADR-046's fees are merged (#298), which removes the §7 precondition for a public network.
Nothing says when `pull` becomes the default, so every fresh Agent (`agent-cli init`, the Compose
stack, the public testnet preset) still starts in `off`, where the Control Plane's push is the only
way work arrives. That keeps the Control Plane on the required path, which ADR-043 §2 forbids at the
end of Stage 1.

### The rule

1. `agent-cli init` writes `chain_mode: pull` once the exit criteria below are met, and `off` stays a
   documented rollback value, never a default. `verify` stays for operators who want push dispatch
   checked against the chain.
2. A pushed `DeployRequest` stays accepted in `pull` mode (dual mode, §4): it must match a finalized
   lease naming this Agent and converges on the same `lease_id`. Push is an optimization, never a
   path the Agent depends on.
3. The Control Plane's activation-on-behalf fallback (`CONTROL_PLANE_ACTIVATE_ON_BEHALF`, ADR-049 §8)
   exists only for `off` Agents. It is removed together with StatusOrigin's root arm, and the Compose
   stack switches to `pull` before that removal, not after.
4. No new extrinsic and no new storage read: the write set of §2 and Amendment 1 is unchanged.

### Exit criteria (all required before the default changes)

- Suite 60 passes every row on a fresh chain, reported row by row: forged and unfinalized lease
  refused, push without a lease refused, push plus pull deployed once, restart resumes from chain
  state. The run's log is posted on #228, which is what closes it.
- Suites 70 and 80 pass with the Compose Agent in `pull`.
- Suite 90's K1 to K5 rows pass with the Agent in `pull` (it is the mode those rows assume).
- A `pull` Agent run against `chain_mode: off` neighbours on one chain does not change their behavior
  (§8's rollback stays a configuration change).

### Rollout record (2026-12-23)

The default moved on 2026-12-23, before the exit criteria were all proven in one run. Decided by the
coordinator under Florian's delegation; Florian asked to merge v4.0 first and test it as a whole
afterwards, correcting what the run shows. Suites 60, 70
and 80 had passed in `pull` (run 51130793802); suite 90 in `pull` was still running (run
51397609657). What changed: the Makefile's `AGENT_CHAIN_MODE` defaults to `pull`; `agent-cli init`
writes `pull` and, because `pull` cannot start without a chain spec, refuses to run without
`--chain-spec` unless `--chain-mode off` is given by name (a provider in `off` is not paid, and it is
told so); the container entrypoint follows the same rule (`OPENINFRA_AGENT_CHAIN_SPEC_PATH`, or
`OPENINFRA_AGENT_CHAIN_MODE=off` by name), and the Compose Agent asks for `off` for its first start
only, because the chain does not exist yet. The serde default of a config with no `chain` section stays
`off`, so an existing install is never moved by an upgrade. The exit criteria stay the proof to read
when the run is over; a failure there is corrected, not hidden.

Correction (2026-12-23): run 51397609657 passed, but it is not proof of suite 90 in `pull`. Its log
does not show the mode the Compose Agent ran in, and at that commit a join that ended late could put
the Agent back to `off`, which suite 90 did not check. Suite 90 now reads the mode from the running
Agent's log and fails when it is not the one asked for. The criterion for suite 90 stays open until a
run with that check passes; that run is to be named here.

Proof (2026-12-24): run 51469323352, on `main` at 208e2065, replaces it. Its log says that the running
Compose Agent is in `pull` and that on-chain scheduling is on, and suite 90 passed with K1 to K9 all
`pass`. The criterion for suite 90 is met.

### Not decided here

Pull dispatch on a public network also depends on the multi-operator testnet (#340) and its boot-node
trust anchor (§1). This amendment only fixes the order of operations on the local and testnet stacks.

### Tests required (additions)

1. `agent-cli init` writes the default recorded here, and a config with an explicit `off` is left alone.
2. A `pull` Agent with the Control Plane stopped from the start still deploys a finalized lease
   (suite 70 row 1, run with the Compose Agent in `pull`).
3. A pushed request without a finalized lease is refused by name in `pull` mode, as in `verify`.

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Eclipse: the Agent sees only malicious peers | Withheld blocks; the Agent misses leases or lags | Finality verified, so no forged lease is accepted; several boot peers; the chain lag gate (§5) turns lag into an explicit refusal instead of acting on stale state |
| Compromised Control Plane pushes a request for another provider's lease | Unauthorized work | Check 1 refuses (`provider` mismatch) |
| Compromised Control Plane tampers with the image or definition | Wrong workload runs | Check 2 refuses (`resource_hash` mismatch) |
| Compromised Control Plane tampers with `runtime`, `vm`, `volumes`, or `security_context` | Wrong configuration | **Not closed by this ADR**; closed by #229's full-spec commitment. Named residual |
| Compromised Control Plane withholds pushes | Denial of service | Phase B (pull) removes the dependency; ADR-038 timeout releases capacity meanwhile |
| Junk pushes to exhaust the Agent | Agent CPU / storage reads | Each refusal costs one finalized storage read; only an mTLS-authenticated Control Plane can push at all (ADR-027) |
| Stolen provider key | Attacker signs confirmations for this provider's leases | Same key already impersonates the Agent today; confirmations are public and falsifiable; key rotation per ADR-041 |
| Runtime upgrade changes storage layout | Agent misreads state | `spec_version` range check: refuse and report degraded |
| Light client resource use on small providers | Memory / bandwidth | Warp sync, finalized-only reads; operators may use their own full node instead (§1) |

## Tests required

1. **Light client**: the Agent warp-syncs from the local testnet using only boot peers and reads a
   finalized `Leases` entry. A peer serving an invalid justification is rejected.
2. **Phase A refusals**, each with its own named error: lease absent; lease for another provider;
   `resource_hash` mismatch (tampered image; tampered definition); limits above requirements or
   committed capacity; lease past `end`; lease not yet finalized.
3. **Phase A success**: a matching push deploys, and `confirm_deployed_by_provider` lands from the
   Agent's own account; `DeployConfirmations` and `DeployConfirmed` match the root path's.
4. **Runtime**: `confirm_deployed_by_provider` rejects a caller that is not the lease's provider,
   rejects an unknown lease, and is idempotent; the root-gated path still works during transition.
5. **Phase B**: with no Control Plane push, a finalized `WorkloadScheduled` for this provider leads
   to one deployment from a spec fetched from an untrusted source; a mismatched spec is refused; push
   plus pull for the same lease deploys exactly once.
6. **Readiness**: the chain lag gate refuses new work when finality stalls and lifts when it resumes;
   `stop` is never refused.
7. **Restart**: an Agent killed between local `RUNNING` and the confirmation extrinsic resumes and
   confirms exactly once.
8. **Runtime upgrade**: a `spec_version` other than the one the Agent was built for makes the Agent refuse and report
   degraded.
9. **Wire compatibility**: `buf breaking` passes for the `DeployRequest` additions; an old Agent
   ignores the new fields; a new Agent in `off` mode behaves exactly as today.

These feed ADR-043's kill-test row K4.

## Out of scope

- Tenant identity, spec encryption, secrets delivery (#229).
- Fees and anti-spam (#230). This ADR only constrains: no public-network pull before #230.
- Validator-issued challenges and rewards (#231).
- Peer-to-peer transport and WireGuard without the Control Plane (ADR-020's mesh gate).
- Provider self-registration and activation from the Agent (ADR-041 §3's `activate()`; the Agent can
  submit it once both ADRs are accepted, but this ADR does not design it).
- Splitting the chain account from the Agent identity key (ADR-041's open question).

## Consequences

- `AGENTS.md`'s "The Provider Agent never talks directly to the blockchain" is lifted for the scope
  of §2 at acceptance: finalized reads of the listed storage, and the listed provider-signed
  extrinsics. Any other chain read or write by the Agent needs a further ADR.
- `provider-agent` gains a chain client dependency (smoldot-light) and build-time metadata codegen.
  This is a new framework in a frozen component, which this ADR is the record for.
  smoldot's GPL-3.0 + Classpath-exception licence is accepted, with the obligations in the Status
  section's licence amendment.
- `protocol/proto` gains two additive `DeployRequest` fields (`workload_definition`,
  `scheduling_block_hash`).
- `pallet-scheduling` gains `confirm_deployed_by_provider`; the root-gated `confirm_deployed` is
  removed after the transition release. `SchedulingModeOrigin` then gates only the on-chain
  scheduling kill switch.
- ADR-028's disconnected mode is amended by §5.
- ADR-038 §6's gap is closed for the image and definition in Phase A, and fully once #229 lands.
- ADR-043's kill-test row K4 becomes testable once Phase B and #229 are in.

## Open questions for the accepting reviewer

1. **smoldot-light embedded vs. requiring each provider to run a full node.** This ADR makes the light
   client the default and the full node optional. Should a full node be required instead (simpler
   Agent, heavier providers)?
2. **`MaxFinalityLag`**: is 20 blocks (about 1 minute) the right bound before refusing new work?
3. **Phase A before #229**: is it acceptable to ship verification that covers image and definition
   but not `runtime`, `vm`, `volumes` and `security_context`, with that residual named, or should Phase A wait for
   #229's full-spec commitment?
4. **Failure reporting in Phase B**: a new provider-signed failure call, or reuse of the
   permissionless `abandon_unstarted_lease` after timeout only?

## Verification

Read for this document: `docs/adr/043-control-plane-optional-end-state.md` (full),
`docs/adr/038-on-chain-workload-orchestration.md` §2, §6, §7, threat model;
`docs/adr/028-provider-agent-disconnected-mode.md` §1; `AGENTS.md`; `control-plane/internal/blockchainbridge/networkvalidatorregistrar.go:243`. Checked against source:
`provider-agent/crates/agent-core/src/identity.rs:3,21-22`,
`provider-agent/crates/agent-core/src/local_state.rs` (sled-backed `LocalState`),
`provider-agent/crates/agent-api/src/lib.rs:435-470`,
`control-plane/internal/blockchainbridge/registrar.go:98,387,393`,
`control-plane/internal/orchestrator/worker.go:281,308,807-816`,
`blockchain/pallets/lease/src/lib.rs:51-70,116-200`, `blockchain/node/src/service.rs:153,168`,
`protocol/proto/openinfra/agent/v1/agent.proto:82-97`, and `blockchain/pallets/scheduling/src/lib.rs`
on branch `feat/onchain-scheduling-slice-1b-pallet-scheduling` (`:95-106,326-333,385-434,438-470,
526-699`). That branch is not merged; line numbers refer to its head at the time of writing.

## Amendment 3 — read the epoch record for replicated volumes and databases (Accepted, 2026-12-21)

Status: **Accepted** by the repository owner, 2026-12-21, via the project's decision card (recommended option). Refs #350, ADR-058 §10, ADR-076.

**Why.** A member of a replicated volume or managed-database group must verify, against finalized state,
which epoch is current before it accepts a write (ADR-058 §5.3, ADR-076 §4). That is one storage read the
Agent does not do today, so §2's list must grow. AGENTS.md requires an accepted ADR for any other chain read.

**Change to §2 (reads).** Add one row:

| Storage | Used for |
|---|---|
| `pallet-epoch::Epochs[resource_id]` (name settled by ADR-076) | the current finalized epoch and its writer account, for replicated volumes and database groups the Agent is a member of |

**Scope limits.**
- Finalized state only, never best-block, as in §2.
- Read only for resources whose group definition names this Agent's account. No other epoch is read.
- No new write. Epoch records are written only by the tenant's signed key (ADR-076 §2); the Agent never writes one.
- Same finality rule as §1: a member that cannot verify finality refuses writes and reports degraded.

**Tests required before code.** A read for a resource the Agent is not a member of returns nothing and
writes nothing. A read below finality is refused. The Agent refuses writes when the read fails (fail closed).

## Amendment 4 — read-only access to the gateway registry (Accepted, 2026-12-22)

Decided by the coordinator under Florian's delegation of technical acceptances (technical scope only; money, security posture and the project goal stay with Florian).

The Agent may read, from finalized state only, one entry of `pallet-gateway::Gateways[account]`: the gateway's transport key and its bond. It uses the read for one purpose: to check the signature on a challenge that a gateway sends (ADR-069 Amendment 1, GP3b). A challenge is answered only when the entry exists and its bond is held at that finalized block. The entry must not exist (removed, deregistered) or hold a zero bond (not bonded), and in either case the challenge is refused.

The pallet has no suspended or unbonding state. A gateway is either registered with its bond held, or it is not in the map. If a status field is added to the pallet later, this amendment must be revised before the Agent reads it.

The Agent reads no other gateway state and writes nothing to the chain. If the registry cannot be read or does not decode, the Agent refuses every challenge. It keeps no cache of entries and does not fall back to an unsigned answer.

## Amendment 5 — the eclipse rule for the light client source (Accepted, 2026-12-22)

**Status: Accepted, decided by the coordinator under Florian's delegation (2026-12-22).** Security has no objection to the code with `warn` as the default. The limits below were added after that review, as text only.

**Context.** The light source verifies GRANDPA finality and every storage read against the finalized state root (§1, §2). A boot peer therefore cannot forge state or finality. It can still withhold blocks, and if every peer an Agent dials is controlled by one party, that party can keep the Agent on a stale view that is still valid. The wall-clock bound in the readiness gate (§5, `FinalityStalled`) already refuses new work once the finalized head stops moving. This amendment raises the cost of the remaining attack, an eclipse by a few boot peers.

**Rule.**

1. **Census.** At source construction the Agent counts the boot peers in the chain spec's ADR-048-compliant `bootNodes`. An entry counts as distinct only if neither its peer id nor its address (the multiaddr without the `/p2p/` part) was already counted. Duplicates by either key count once.
2. **Pin.** The config names the chain spec's sha256 (`chain.chain_spec_sha256`, hex). A spec whose bytes do not match the pin is refused at start, as any invalid spec is. An Agent with no pin is *unpinned*.
3. **Minimum.** `chain.min_boot_peers` defaults to 2. An Agent is below the minimum when its census is smaller, or when it is unpinned.
4. **Enforcement.** `chain.eclipse_enforcement` is `warn` or `refuse`, and defaults to `warn` in this release.
   - `warn`: the Agent logs a warning at start, and again each time the readiness gate runs while below the minimum. It takes new work as before.
   - `refuse`: while below the minimum, the readiness gate fails with the named reason `ECLIPSE_RISK`. The existing gate then refuses new deployments on both paths: the pushed `DeployRequest` verification (agent-api) and the pull watcher's scan. Nothing else changes.
5. **Staleness.** Unchanged: §5's `FinalityStalled` bound applies in every mode and refuses new work on its own.

**What running workloads see.** Neither mode stops a running workload, and signed stops are never refused by this rule.

**What the rule does not prove.** Two configured peers do not prove two honest ones. Finality proofs protect against forged state. The census only makes keeping an Agent on stale state more expensive.

**Limits.**
- The pin fixes the bytes of the spec file, not the chain's history. A pinned spec with an old starting point does not stop a branch signed by a former authority set. Whoever holds those keys can keep finalizing fresh blocks, and nothing in the Agent stops that today. The protection is a recent starting point in the spec, with a new pinned hash.
- The staleness bound covers a finalized head that stops. It does not cover a head that is slowed down: a head that still moves, for example one block per limit, counts as healthy while each new block arrives inside the limit.
- The census counts the boot peers listed in the spec, not the peers the Agent is really connected to. A spec can list two peers that never answer, and the rule counts both.

**Rollout.**
- This release ships `warn` as the default, so no Agent stops taking leases on upgrade.
- `refuse` becomes the default once the public testnet's chain spec lists at least two boot peers. Adding one is an operator change: take a second authority node's multiaddr (`/ip4/…/tcp/30333/p2p/…`), add it to the spec's `bootNodes`, regenerate the spec, and update `chain.chain_spec_sha256` in each Agent's config. Nothing on the public testnet changes in this PR.
- Local dev (one node) runs in `warn`. There is no separate opt-out.

**Tests required.**
- Census: a duplicate peer id, a duplicate address, and two distinct entries.
- Pin: a spec whose bytes differ from the pin is refused at start.
- `warn` below the minimum: readiness passes and a warning is logged.
- `refuse` below the minimum: readiness fails with `ECLIPSE_RISK`, and a pushed `DeployRequest` is refused by name.
- `refuse` with a running workload: the workload is untouched and a signed stop still completes.

## Amendment 6 — what the "stopped" and "failed" acknowledgements require (Accepted, 2026-12-22)

Decided by the coordinator under Florian's delegation of technical acceptances (his « Oui » of 2026-12-21; technical scope only, the money rules stay with Florian and stay open below).

### The gap

Issue #228's acceptance criteria say the Agent "signs its own acknowledgements on-chain (deployment
confirmed, stopped, failed)". §2 lists only `confirm_deployed_by_provider` and, for Phase B, "a
provider-signed failure report on an unconfirmed lease", whose shape it left to the implementation
(open question 4). Nobody owned the "stopped" and "failed" acknowledgements, and the criterion has
been read as a promise of two new calls. This amendment says what it requires.

### The rule

1. **Confirmed** is `confirm_deployed_by_provider`. `RUNNING` is recorded only after the finalized
   confirmation. Unchanged.
2. **Failed before confirmation** is `abandon_unstarted_lease`, which is permissionless. The Agent
   submits it itself after `DeploymentTimeout` (§4, `abandon.rs`). This is §2's "failure report", in
   the shape question 4 allowed. No new call.
3. **Stopped** has no provider-signed call. An `Active` lease ends by the tenant's
   `request_completion`, by `expire_lease` (anyone, after the term) or by `dispute_lease`. The Agent
   reads the finalized lease and stops the container when it is terminal or disputed (the pull
   watcher's sweep, #438). A terminal lease also takes the container and its volumes away. A dispute
   does not: the container is stopped for good, and its volumes stay until the tenant's stop, the
   ruling or the lease's end, because a dispute is what a tenant opens when a workload went wrong.
   What a failed or lost workload left goes in the same sweep only when the lease is `Completed` and
   its consumer is the tenant whose signed spec was deployed. For a lease held by another account, such
   as a Control Plane's, the Agent cannot tell why it ended: it keeps the data until a `Stop` or the
   recorded term.
   This is accepted by the coordinator under the owner's delegation, 2026-12-24. The provider is not
   paid for the disk it holds in that time: storage is not measured today, for any workload.
   **The tenant cannot read that data.** The container never starts again, and a snapshot needs an
   `Active` lease. A tenant that needs its data copies it before it disputes. Every client that offers
   `dispute_lease` says so before the tenant signs; none offers it today. A signed "stopped" would decide nothing the lease state does not already
   say.
4. **No new extrinsic, no new storage read.** The Agent's write set stays that of §2 and
   Amendment 1.

### What is not solved

**A workload that fails after its confirmation is still a gap.** If the container dies or is lost
while the lease is `Active`, the chain is not told. The lease stays `Active` until the tenant
completes or disputes it, or the term ends, and the provider's committed capacity stays held until
then. The Agent can stop charging for usage it did not measure, but it cannot end the lease.

A provider-signed "failed" call would give the provider a way to end a lease early. Whether it may,
what the tenant pays up to that point, what the provider's bond and reputation lose, and who may
close the escrow depend on the money rules that have not been decided (issue #152 and the escrow
closing notes). This amendment does not add that call and does not close the gap; it is tracked with
#152 and must be designed together with the answer on those rules.

### Effect on #228

The criterion is met by items 1 to 3 above. The gap in "What is not solved" is not part of #228 and
is not a reason to keep it open once the remaining exit criteria of Amendment 2 and the eclipse rule
are met.

### Tests required (additions)

None new. The rows already cover the three cases: suite 60 (confirm, restart), suite 70 (K5, the
Agent removes the container of a lease the tenant completed) and the `abandon` tests in `pull.rs`.

## Amendment 7 — the operator can pause the provider (Accepted, 2026-12-24)

Accepted by the coordinator under the repository owner's delegation for technical decisions.

The Agent publishes its own offer (ADR-049 §2), and an offer has no expiry. No shipped tool could take it back, so a
provider that wanted to leave, or to stop for maintenance, kept receiving leases it would not serve.

### The rule

1. **One more call.** The Agent may sign `pallet-resource-market::remove_offer`, with the provider key. It is the
   opposite of `announce_offer`, which it signs already, and touches only the signer's own offer.
2. **Only on the operator's word.** `agent-cli pause` saves the pause next to the Agent's state, then withdraws the
   offer. A running Agent in `verify` or `pull` reads the pause and withdraws the offer too, so the pause holds even if
   the command could not reach the chain. The Agent never decides a pause by itself.
3. **A pause lasts.** It outlives a restart and a new join. Only `agent-cli resume` ends it. When the Agent
   cannot tell whether it is paused, it signs nothing: it neither offers nor withdraws.
4. **Nothing else stops.** A lease placed before the withdrawal is deployed, confirmed, metered and ended as usual,
   and the pallet keeps its committed capacity. The Agent does not refuse a lease because it is paused.
5. **The Control Plane's scheduler too.** While paused, the heartbeat reports no free CPU, memory or storage, and
   unchanged totals, so a workload placed off chain does not go to this provider either.
6. **Resuming** publishes the offer as at the first start: capacity, then zone and VM capability, then GPUs. The
   Agent's own checks apply (not `Active`, or a change of chain to confirm: no offer).

### What this does not solve

A provider that dies without warning withdraws nothing. Its offer stays, and the chain can still choose it
(a placement change in the runtime is proposed separately).

### Tests required (additions)

- A withdrawal submits `remove_offer` and nothing else, and submits nothing when there is no offer.
- An Agent that starts paused withdraws its offer once, never announces it, and offers again once resumed.
- A paused Agent reports nothing free and unchanged totals.
- The call index matches the pallet source.

## Amendment 8 — `chain_mode: off` takes no new work (Accepted, 2026-12-24)

Accepted by the coordinator under the repository owner's delegation for technical decisions (2026-12-21).

Since ADR-045 Amendment 2 only the provider's own Agent activates its lease. An Agent in `off` never does, so a
workload placed on it could not reach `RUNNING`: it failed with `LEASE_NOT_ACTIVE` after minutes of tries. Yet such an
Agent still published an offer at its join and accepted deployments. `off` is also what a config without a `chain`
section means, so an upgraded install could be in it without its operator choosing it.

### The rule

1. **No offer.** In `off` neither the join nor `agent-cli resume` publishes one, and the heartbeat reports nothing
   free, with unchanged totals, as during a pause (Amendment 7 rule 5).
2. **A left offer goes.** An Agent that starts in `off` withdraws the offer that an earlier join or mode left, with the
   `remove_offer` call of Amendment 7. This is the one thing the daemon uses the chain for in `off`: it reads its own
   offer in finalized state, signs at most that call, and drops the connection. It tries again until the chain
   answers. With no `chain_spec_path` it cannot, and logs what to set.
3. **No new workload.** A deployment is refused with `chain_mode_off`, and the refusal says what to change:
   `chain.chain_mode: pull` and `chain.chain_spec_path`, then a restart.
4. **What runs goes on.** `off` stays the documented rollback of §8. Workloads that run when the mode changes keep
   running until their lease ends or they are stopped. The Agent answers a repeated deployment of one of them as before.
   Once the Agent has seen one stop, it does not start it again.
5. **The rest stays.** Joining, storage and the one-shot commands (`register`, `bond`, `activate`, `account`, `pause`)
   work in `off`. The Agent does not refuse to start.
6. **Back to `verify` or `pull`.** The Agent's own loop publishes the offer once the provider is `Active`.

This replaces "today's behaviour" as the meaning of `off` in §8, and required test 9 with the tests below.

### Tests required (additions)

- In `off` a new deployment is refused by name before the executor, and a workload that already runs is answered.
- An Agent that starts in `off` withdraws a standing offer once the chain answers, submits nothing else, and submits
  nothing when there is no offer.
- An Agent in `off` reports nothing free and unchanged totals.
- `make dev-up` moves its Agent from `off` to `pull`, and the offer is then published.

## Amendment 9 — reading a customer's current key on chain (Accepted, 2026-12-25)

Status: Accepted by the repository owner, 2026-12-25, after the security review. The repository owner said yes on 2026-12-25 to the question: may the Agent read a customer's current key on the chain, read-only, so that a customer who changed their key can still call their functions?

**Why.** A customer may rotate the key that signs their requests. Today the Agent compares the signer of a function call with the lease's `consumer`, which is the customer's account and doesn't change. So a customer who rotated their key cannot call their functions, and the replaced key keeps working while the lease runs.

**Change to §2 (reads).** Add one row:

| Storage | Used for |
|---|---|
| `pallet-keys::CurrentKey[account]` | the key in force for the `consumer` of a lease this Agent runs, to check the signer of a function call (ADR-067 §1.2) |

**Rule.**
- **Use.** Only for a tenant-signed function call (`FunctionService/Invoke`). Another use needs its own amendment.
- **Whose key.** The account is the `consumer` of the finalized lease the call names, never an account taken from the request. The key is read only after the signature verifies under the key the request gives, and only when the lease is `Active` and names this Agent. The call is accepted when the signing key equals the key in force. The function still belongs to the account: everything after this check uses the lease's `consumer`, not the signing key.
- **No entry.** A read that succeeds and finds no entry means that the account never rotated: the key in force is the account itself. A read that fails, or an entry that does not decode, is not "no entry".
- **Head.** Finalized state only, never best-block. The lease and the key are read at the same finalized head.
- **Maximum age.** The call is refused when §5's bounds are passed: the finalized head has not advanced for `max_finality_stale_secs` (60 seconds by default), or is more than `max_finality_lag` blocks behind. This covers the lease read too.
- **Cache.** At most one finalized block, as ADR-067 Q1 recommends: when the finalized head changes, the key is read again.
- **The old key.** It is refused from the first finalized head that holds the rotation, for every call checked at that head or later, also a call signed before the rotation. If the Agent's head stops, the old key can pass until the maximum age above, and then every call is refused. A call already accepted runs to its end.
- **When the chain cannot be read.** The call is refused (no connection, no finalized head, a head too old, an entry that does not decode). The Agent never falls back to a key it has seen before.

**What does not change.** No new write. No new request field: the request already names the signing key. The accepted signature schemes stay those of ADR-067 (Ed25519 and Sr25519).

**Limit.** As in Amendment 5, a head that is slowed down but still moves counts as fresh.

**Tests required.**
- The new key is accepted and the old key refused at the first finalized head that holds the rotation; before it, the reverse.
- A customer who never rotated is accepted, and a failed or undecodable read is refused, not taken as "never rotated".
- A key that is in force for another account is refused.
- A head older than the bound refuses the call, with the old and with the new key.
- After a rotation, the function handler receives the lease's `consumer` as the account.

## Amendment 10 — reading a customer's current key for deliveries (Accepted, 2026-12-26)

Status: Accepted by the repository owner on 2026-12-30. This text merges with the code that uses it (slice 2), not before.

**Why.** ADR-045 Amendment 12 says that a customer's deliveries (an image layers part, a public address declaration, a log grant, and the customer's composite key in a new spec or declaration) are signed by the key in force for the customer's account, not by the account's first key. To check such a delivery, the Agent must read the key in force, as Amendment 9 already lets it do for function calls.

**Change to §2 (reads).** Add one row, with Amendment 9's row:

| Storage | Used for |
|---|---|
| `pallet-keys::CurrentKey[account]` | the key in force for the `consumer` of a lease this Agent runs, to check a customer's signed delivery (ADR-045 Amendment 12) |
| `pallet-keys::CurrentKey[account]`, `IdentityOfKey[key]`, `RetiredKeys[key]`, `Rotations[account]` and `KeyHistory[account, n]`, in the storage node role | the key in force for a customer that the node lists, and until when a replaced key's grants are still taken (ADR-068 Amendment 5) |

**Rule.**
- **Use.** Only to check a signature on a delivery that the lease's customer makes for a lease this Agent runs: an image layers part, a public address declaration, a log grant, or the Ed25519 half of the customer's composite key in a new spec or declaration. The storage node role follows ADR-068 Amendment 5 instead of the next point and of the point on the cache. Any other use needs its own amendment.
- **Whose key.** The account is the `consumer` of the finalized lease the delivery names, never an account taken from the delivery. The key is read only when the lease names this Agent and is `Created` or `Active`: the spec and the layers part are checked before the lease starts.
- **No entry.** An entry that is absent means that the account never changed its key: the key in force is the account itself. A read that fails, or an entry that does not decode, is not "no entry".
- **Head.** Finalized state only. The lease and the key are read at the same finalized head.
- **Maximum age.** Refused when §5's bounds are passed, as in Amendment 9.
- **Cache.** At most one finalized block: when the finalized head changes, the key is read again.
- **When the chain cannot be read.** The delivery is refused. The Agent never falls back to a key it has seen before.
- **What the Agent already applied.** A delivery the Agent applied before the key changed, and only those same bytes, stays in use after the Agent first reads the change for at most 24 hours or 28,800 finalized blocks, whichever ends first. A failed read does not end it sooner. The period survives a restart of the Agent and a second change, and a clock set back does not extend it.

**What does not change.** No new write. No new request field. The accepted signature schemes stay those of ADR-067 and ADR-045.

**Tests required.**
- A delivery signed by the new key is accepted, and by the replaced key refused, from the first finalized head that holds the change; before it, the reverse.
- A customer who never changed its key is accepted, and a failed or undecodable read is refused, never taken as "never changed".
- A key in force for another account is refused.
- A head older than the bound refuses the delivery.
- An applied delivery is used for at most 24 hours after the first read of the change, also across a restart; a clock set back does not extend it.
- A layers part and a spec are accepted while the lease is `Created`; no delivery is accepted for a lease that is over or names another Agent.

**Effect on the rest of this ADR (on acceptance).** Amendment 9's rule for function calls is unchanged. This amendment adds the deliveries of ADR-045 Amendment 12 to §2.

## Amendment 11 — the Agent keeps the fees that end its open orders (Accepted, 2026-12-31)

Status: Accepted by the coordinator under the repository owner's delegation for technical decisions.

**Why.** Closing an order and collecting its pay are signed calls, and the chain refuses a call when the account can't
pay its fee. The Agent reported a low balance (ADR-046 §2) and went on taking orders. An Agent that spends its last
units on new orders does the work, then can neither close it nor be paid.

**Rule.**
1. **The reserve.** It is the most that it can cost to close and collect every open order the Agent holds: 15 units
   for an open escrow (closing 10, collecting 5), 5 for a charge that is only held, nothing for a lease without an
   escrow of its own. An escrow the Agent can't close (its lease ended without starting, its workload failed before the
   lease started, or every try is spent) counts for nothing, so a tenant that leaves one there takes no units from the reserve.
2. **A new order** is taken only while the free units cover the reserve and the new order's own fees, 19 units from
   its start to its pay. Below that, a pushed order is refused with `not_enough_for_fees` and the figures, and an order
   placed on chain is not fetched: its deployment timeout releases it.
3. **The offer goes.** `remove_offer` may now also be signed in this case, and only if the units left still cover the
   reserve after it. Amendment 7's rule 2 is unchanged for a pause. The heartbeat reports nothing free, with unchanged
   totals.
4. **Back by itself.** Once the free units reach the need plus 20, the offer is published again and orders are taken.
   The margin keeps the Agent from paying for a withdrawal and a new offer again and again.
5. **What is open goes on.** A stop, a closing, a payout, and a repeated deployment of an order that is already here
   never read the reserve. Only a partial statement does: it is skipped when its fee would come out of the reserve, and
   the closing statement charges the same usage.
6. **The operator is told.** One error in the log when orders stop being taken, one line when they are taken again,
   and a `Fees:` line in `agent-cli doctor` with the free units, the reserve and the need.

**What does not change.** No new call and no new storage item: the balance, the leases, the escrows and the held
charges are read already. Without a chain source, and until the first successful reading, nothing is refused. A failed
reading keeps the last one. The fees come from `sdk/vectors/provider-fees.json`, which a runtime test compares with the
runtime's own prices.

**Limit.** The balance is read once a minute. Every order taken since the last reading counts with all its fees.

**Tests required.**
- A new order is refused by name one unit below the need and taken at the need; a deployment that is already here is
  not refused.
- An order placed on chain is not fetched while the account is short, is fetched once it is funded, and is abandoned at
  its timeout.
- The offer is withdrawn once, not when the withdrawal can't be paid from outside the reserve, and is published again
  once the account is funded.
- What a lease still needs follows its escrow, its hold, its state and the closing tries left.
- A partial statement is not sent from the reserve.
- The fees equal those of the runtime.

## Amendment 12 — the Agent reads placed leases by their number (Accepted, 2026-12-31)

Status: Accepted by the coordinator under the repository owner's delegation for technical decisions, after the
security review.

**Why.** The watcher (§4) finds its leases in two maps of the chain, `ScheduledLeases` and `Leases`. The runtime never
removes a lease, so both only grow, and their keys follow no useful order. The chain numbers the leases it places one
after the other, so an Agent that keeps the last number it read needs only the new ones.

**Change to §2 (reads).** Add one row:

| Storage | Used for |
|---|---|
| `pallet-scheduling::NextLeaseId` | how far to read `ScheduledLeases` by number |

**Rule.**
1. **Placed leases.** The numbers start at 2^32. Each pass reads the leases from the first unread number up to
   `NextLeaseId`, 256 per request, each one once: a lease's provider never changes, so another provider's lease is
   never read again.
2. **Open leases.** The Agent's own leases are kept in a list and read again at each new finalized head. One leaves
   the list when nothing is left to do for it: it is completed or expired, its placement was withdrawn and its term
   ended with it, or it is confirmed and past its end. A disputed lease stays. So does a lease that still runs, when a
   read doesn't show its placement.
3. **Leases created without the chain's placement** have numbers below 2^32, in no order. The Agent walks the `Leases`
   map for them, one page of 256 per pass, and starts over at its end. Such a lease holds no capacity on chain, and its
   order reaches the Agent by the push path: the walk only records that the lease exists.
   On a chain with more than 4,096 placed leases, the walk goes through the map in slices, by the first bytes of the
   key. The light client fetches every key under the prefix it is asked for, whatever the page size.
4. **What is saved.** The first unread number, the open leases and the walk's position are kept in the Agent's local
   state, per chain (genesis hash). They are saved after the read, never before. Without them, or when they can't be
   read, the Agent reads everything again.
5. **A number is passed over only once it was read.** When neither the placement nor the lease is there yet, the read
   saw an older head: the Agent stops at that number and tries again.
6. **Fewer leases than were read before** mean that the chain started over or that the node is behind. The Agent says
   so in its log and reads from the first number again.
7. **Time limits per pass.** 10 seconds for new leases and 20 for the open ones, checked before each request or lease.
   The walk reads one page. A pass that reaches a limit goes on at the next poll, without waiting for a new head, and
   starts with the first open lease it had no time for.
8. **One lease that can't be read** delays neither the next ones nor the open ones.
9. **The stop of finished workloads** runs in a loop of its own. It never waits for the reading of leases or for a
   delivery.

**What does not change.** Finalized state only, behind §5's readiness gate. No new write. No lease is removed from the
chain: its record is what a statement, a dispute or a proof refers to.

**The first reading of a chain with many leases.** Measured on a test chain with 100,000 placed leases, a tenth of them
released, the chain and the Agent on one machine:

| Source | One lease per request | 256 leases per request |
|---|---|---|
| the operator's own node | about 80 seconds | 3 seconds |
| the light client | about 2 minutes | 5 to 7 seconds |

Over a network, each request also waits for one round trip. At 100 ms, that adds about 80 seconds to the 782 requests
above, and nearly 3 hours to 100,000 single ones. This is why the reads are grouped. With the pauses between passes,
the Agent has then caught up in about 2 minutes.

Leases are read in the order of their numbers, so **a new order waits until the Agent has caught up**: a few seconds to
about 2 minutes on such a chain, once, at the first start or when the saved state is lost. The chain keeps the order
for `DeploymentTimeout` (4,096 blocks, over 3 hours), so the wait doesn't lose it. Open leases already found are served
at each pass, and finished workloads are stopped meanwhile.

**Limit.** The walk of 100,000 leases takes about 25 minutes, one page per block. This delays only the record that a lease
without placement exists.

**Tests required.**
- In a list of 5,000 placed leases, those of this Agent are found at the start, in the middle and at the end. Another
  provider's lease is read once, also after a restart, and a new lease is found without reading the list again.
- A lease leaves the open list only in the cases of rule 2.
- With mailboxes that never answer, a pass ends within its limit, and every open lease gets its turn.
- A lease that is not there yet is not passed over, and a chain that started over is read from its first lease.
- A record that can't be decoded hides no other lease.
- The walk covers the whole map page by page, also after a restart, and in slices on a chain with many leases.
- Leases are read 256 per request, and an answer that leaves out a key is an error, never an absent lease.
- A lease that still runs is neither passed over nor dropped when its placement isn't seen.
- A finished workload is stopped while the reading of leases waits.
- The numbers' first value and the storage item are those of the pallets' source.
