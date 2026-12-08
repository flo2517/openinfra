# Phase A design — Agent chain access and pre-deploy verification (issue #228, ADR-044 §3)

**Status.** Design document only — no code is proposed or included here. It designs the Phase A
scope of [ADR-044](adr/044-agent-chain-access-and-pull-dispatch.md) (Accepted): the Provider Agent
gains chain access, and every pushed `DeployRequest` is verified against **finalized** chain state
before the executor runs. Issue #228 carries the implementation; this document is its design, split
into reviewable slices (§7).

**Written against** `origin/main` at `3039cc5` (ADR-045 accepted, PR #233), plus the three stacked
branches this design depends on (§7.1). Every `file:line` claim was verified against those refs; the
full list is in §Verification.

**Scope guard.** No slice of this plan touches `blockchain/` or `protocol/`: the runtime extrinsic
(`confirm_deployed_by_provider`, A1) and the two additive `DeployRequest` fields (PR #238) already
exist on their own stacked branches and must merge first (§7.1). This design also does not amend any
ADR; where it deviates from an ADR's wording it says so explicitly and defers to the owner (§8).

---

## 1. Context and what already exists

### 1.1 What ADR-044 §3 requires (summary)

The Control Plane still pushes `DeployRequest` (gRPC/mTLS, unchanged). The Agent stops trusting it:
a pushed request executes **only if it matches a finalized lease naming this Agent**. Four checks
run, in order, before the executor is called (§3 below); any failure is an explicit
`FAILED_PRECONDITION` refusal carrying the check's name — never a silent fallback to trusting the
push. After `RUNNING` is confirmed locally, the Agent submits `confirm_deployed_by_provider(lease_id)`
itself, signed with its own provider key. ADR-044 §5 adds a chain-lag readiness gate
(`MaxFinalityLag` = 20 blocks) that turns a stale chain view into an explicit refusal, and §8 fixes
the rollout: a `chain_mode` setting (`off` / `verify` / `pull`), Phase A shipping `verify`
alongside today's `off` behaviour in one release.

### 1.2 What already exists (verified)

**The Agent's identity is its chain account.** The Agent holds an Ed25519 `SigningKey`
(`provider-agent/crates/agent-core/src/identity.rs:3,21-22`; `Ed25519IdentityManager::sign` at
`:77-80`), and the bridge registers the provider on-chain under that same 32-byte public key
(`control-plane/internal/blockchainbridge/registrar.go:393` `EnsureActive(ctx, provider
[ed25519.PublicKeySize]byte)`). No new key, no new registration: the Agent can already sign for its
own provider account. ADR-044 §7's domain-prefix rule applies to new signed messages: Substrate
extrinsic signing payloads are SCALE-encoded and bound to genesis hash + runtime versions, so they
cannot collide with the Agent's `openinfra-…-v1\0`-prefixed messages, but every new Agent-signed
message must keep a domain prefix.

**Durable local state already maps leases to containers.** `LocalState` (sled) persists a
`WorkloadRecord` per workload (`provider-agent/crates/agent-core/src/local_state.rs:142`), carrying
`lease_id` (`:144`), `container_id` (`:147`), `phase` (`WorkloadPhase`, `:49-57`), `lease_end`
(`#[serde(default)]`, added by ADR-028 §3) and the security-group/volume records. The record is
written **before** `deploy()` returns (`agent-executor`'s `store_workload` calls inside
`DockerExecutor::deploy`, `provider-agent/crates/agent-executor/src/lib.rs:1430` ff.), which is
exactly the ordering ADR-044 §6 needs ("records `lease_id → container` before the confirmation
extrinsic is submitted"). `reserve_workload` (`:481`) already makes deploy idempotent on
`workload_id`: a retried deploy of an existing record inspects the container and reconciles
(`lib.rs:1438-1470`) instead of creating a second one. This is ADR-028's mapping; no new sled
structure is required for Phase A (see §4.4 for the one caveat).

**The deploy path today.** The gRPC handler `AgentGrpcServer::deploy`
(`provider-agent/crates/agent-api/src/lib.rs:435`) checks the ADR-028 disconnect gate
(`:447`, `FAILED_PRECONDITION`), then sends `AgentEvent::CmdDeploy` onto the event bus (`:461`);
the event loop in `provider-agent/crates/agent-cli/src/main.rs:213` calls
`Executor::deploy` (`agent-api/src/lib.rs:175-176`). The executor is a `RoutingExecutor`
(`agent-executor/src/lib.rs:1715,1755`, constructed at `agent-cli/src/main.rs:202`) dispatching to
`DockerExecutor::deploy` (`lib.rs:1430`) or `VmExecutor::deploy`
(`agent-executor/src/vm/mod.rs:321`, `impl Executor` at `:640`). `DockerExecutor::deploy` starts
with `deployment()` validation (`lib.rs:1016`), which already enforces `lease_end` presence
(ADR-028 §3) and the policy ceilings.

**The proto fields exist on PR #238's branch.** `DeployRequest` on `main` carries fields 1–9
(`protocol/proto/openinfra/agent/v1/agent.proto:82`, ending at `security_context = 9`). Branch
`feat/deploy-request-verification-fields` (PR #238, commit `9636469`) adds the two additive fields
ADR-044 §3 planned: `bytes workload_definition = 10` (the exact encoded `WorkloadDefinition` bytes
the Control Plane hashed) and `bytes scheduling_block_hash = 11` (the finalized scheduling-decision
block hash; the PR description is explicit it is "audit correlation, not Agent-verified"), and
`fdb2c0a` already adapts the provider-agent exhaustively to them. **These fields are not on `main`
yet** — Phase A slices stack on #238 (§7.1).

**The hash formula is exact and single-sourced.** `canonicalResourceHash`
(`control-plane/internal/orchestrator/worker.go:807-816`):

```
sha256("openinfra-resource-v1\0" || definition || 0x00 || image)
```

where `definition` is the protobuf-encoded `WorkloadDefinition` and `image` is `item.Image`. Both
lease paths fill the lease's `resource_hash` with it: the off-chain path at
`worker.go:281` (`AssignLease(..., canonicalResourceHash(item.Definition, item.Image), ...)`), the
on-chain path because `schedule_workload` passes its `workload_id_hash` (same function, ADR-038 §2)
to `create_lease` as `resource_hash` (slice 1b,
`blockchain/pallets/scheduling/src/lib.rs:621-644` on the stacked branch). `WorkloadDefinition`
itself is `protocol/proto/openinfra/shared/v1/shared.proto:107-113` (`workload_id`, `profile`,
`requirements`, `constraints`, `duration_seconds`).

**The lease storage and its states.** `pallet-lease` (on `main`): `Lease { provider, consumer,
resource_hash: [u8;32], start, end, state }` (`blockchain/pallets/lease/src/lib.rs:63-70`), stored
at `Leases: map LeaseId → Lease` (`:86`); `LeaseState ∈ {Created, Active, Completed, Expired,
Disputed}` (`:51-57`). A lease is created `Created` (`:152`) and reaches `Active` only via
`update_lease_state` (`:166-186`, transition `Created → Active` at `:178`). **Both** lease paths
pass through the bridge's `EnsureLeaseActive` before the orchestrator dispatches a deploy
(`worker.go:308`, LEASE_PENDING state; the same call exists on the slice-1b branch at
`worker.go:303`), and the DEPLOYING state that actually pushes `DeployRequest` comes only after
LEASED (`worker.go:327`, dispatch at `:412`). So in every legitimate Phase A flow the lease is
**Active** by the time the Agent sees the push — see §3.3 check 1.

**The scheduling records (slice 1b branch, carried by the A1 branch).**
`ScheduledLeases: map u64 → SchedulingRecord` where `SchedulingRecord { workload_id_hash: [u8;32],
provider: AccountId, cpu: u32 (millicores), ram: u64 (MB), storage: u64 (GB), scheduled_at }`
(`blockchain/pallets/scheduling/src/lib.rs:330-337,396-398` on
`origin/feat/scheduling-confirm-deployed-by-provider`); `DeployConfirmations: map u64 →
BlockNumber` with `0 = unconfirmed` (`:436-438`); `NotTheScheduledProvider` error (`:515-517`).

**The extrinsic already exists (A1).** `confirm_deployed_by_provider(origin, lease_id)`
(`call_index(4)`, `:750-770` on the A1 branch): `ensure_signed`, requires
`caller == ScheduledLeases[lease_id].provider` (`:754-758`), is an **Ok no-op when already
confirmed** keeping the first confirmation's block (`:761-765`), and writes the same
`DeployConfirmations` marker and emits the same `DeployConfirmed` event as the root-gated
`confirm_deployed` (`:706-717`), which is kept for one release per ADR-044 §8. The A1 branch is
stacked: 1a (`ae9656c`) → 1b (`42261fa`, `129dfe8`) + review fix (`1290763`) → A1 (`7e4ba04`).

**The Control Plane's SCALE precedent.** The Go bridge already hand-rolls generic extrinsics —
SCALE-encoding the call + `extra` (Immortal era ++ compact nonce ++ compact tip), the implicit
`spec_version`/`transaction_version`/genesis-hash tail, blake2b hashing over 256-byte payloads,
Ed25519 signing, and `author_submitExtrinsic` submission with bounded tip-bumping
(`control-plane/internal/blockchainbridge/registrar.go:328-346` `submitSigned`, `:490-513`
`signCall`, `:593-620` `twox128`/`compactUint`, `:515-524` `leaseStorageKey`), plus finalized
reads (`rpc.go:134` `state_getRuntimeVersion`, `:150` `chain_getFinalizedHead`, `:182`
`state_getStorage`) and the exact-match runtime-version gate
(`networkvalidatorregistrar.go:243`, `supportedSpecVersion = 4` /
`supportedTransactionVersion = 2` at `registrar.go:55-56`). The Rust Agent mirrors this pattern
rather than adopting a heavyweight client framework (§2).

**What the Agent has today: no chain dependency at all.** `provider-agent/Cargo.lock` contains no
`smoldot`, `substrate`, `sp-*`, `frame-*`, `sc-*` or `jsonrpsee` crate (verified by grep), and the
Agent's only outbound connections are to the Control Plane (`ControlPlaneSettings.endpoint`,
`provider-agent/crates/agent-core/src/lib.rs:59-61`). The Agent has **no network path to a chain
node yet** — §4.2 designs it.

**Fees are already settled in direction.** ADR-046 (Accepted on its branch, PR #236 open) makes the
first valid `confirm_deployed_by_provider` a **free duty refund** (§2's table and §5's refund list
explicitly name it), and the runtime has no `pallet-transaction-payment` today (ADR-032 §1,
restated in ADR-043 Context and ADR-044 §7). Phase A's single provider-scoped extrinsic per lease
is therefore feeless-acceptable on the local testnet; no public-network pull before #230's
implementation (ADR-044 §7).

### 1.3 What the Agent lacks today (the gap this design closes)

- No chain view: the `deploy` handler trusts the push after the disconnect gate
  (`agent-api/src/lib.rs:435-470`).
- No `workload_definition` consumer: fields 10/11 don't exist on `main` (PR #238 adds them).
- No signing path to the chain: the identity key signs Control-Plane-facing messages only.
- No chain-side confirmation: `RUNNING` is reported to the Control Plane
  (`worker.go:442` `MarkRunning`); the on-chain marker has no Agent writer (A1 adds it).

---

## 2. The light-client decision

### 2.1 The options

**(a) Full embedded GRANDPA light client — `smoldot-light`.** ADR-044 §1 names it as the default
and §Consequences records the decision: *"`provider-agent` gains a chain client dependency
(smoldot-light) and build-time metadata codegen."* Concretely: `smoldot-light` 0.17.x (pure Rust,
no Substrate workspace, embeddable in any Tokio process; verified present in the local cargo
registry cache together with `smoldot` 0.19.x). It connects to full-node peers named by the chain
spec, warp-syncs, **verifies every GRANDPA justification against the authority set** and every
storage read against a finalized block's state root — a malicious boot node can withhold blocks but
cannot forge finality (ADR-044 §1's exact claim). Its JSON-RPC surface (verified in
`smoldot-0.19.4/src/json_rpc/methods.rs:408-456`) covers everything the Agent needs to *read*:
`chain_getFinalizedHead`, `state_getStorage`, `state_getRuntimeVersion`, `state_call`,
`system_accountNextIndex`, `chain_subscribeFinalizedHeads`, `state_getMetadata`.

The honest weight list:

- **wasmtime.** smoldot's default features include `wasmtime` (its only runtime-execution backend —
  `smoldot-0.19.4/src/executor/vm.rs` gates its JIT module on the feature; without a wasm engine
  smoldot cannot execute the runtime and cannot verify state roots). wasmtime is a large build and
  a large binary addition to the Agent. Mitigating fact: wasmtime 36.x is **already in this repo's
  dependency graph** (the `blockchain` workspace depends on it — PR #207 bumped it), so this is not
  a new framework for the repository, only for `provider-agent`. Exact build/binary numbers must be
  measured in slice 1 before the dependency is committed (§8, judgment call J2).
- **License.** smoldot is `GPL-3.0-or-later WITH Classpath-exception-2.0`; the repo carries no root
  LICENSE file and `blockchain/Cargo.toml:19` declares Apache-2.0. This is an owner decision, not a
  technical one (§8, OQ1).
- **Toolchain.** smoldot/smoldot-light are edition 2024; CI pins Rust **1.98.0**
  (`.github/workflows/ci.yml:98,215`) — compatible (edition 2024 needs ≥ 1.85).
- **Runtime glue.** smoldot-light's `DefaultPlatform` is smol-based; bridging its JSON-RPC response
  streams into the Agent's Tokio runtime is a small adapter, not a framework change.
- **Chain spec management.** The Agent needs the testnet chain spec JSON (exportable from
  `blockchain/node/src/chain_spec.rs:28` `local_testnet_chain_spec`, id `openinfra-local`) and the
  genesis hash for extrinsic signing. Config-delivered, version-checked like the runtime versions.
- **What it does NOT cover:** extrinsic submission. smoldot implements no `author_submitExtrinsic`
  (verified: absent from its method table). Even with the light client, **writes go over JSON-RPC
  to a full node** (boot peer or operator node) — the node merely relays a provider-signed
  extrinsic, and the Agent verifies the *result* through its own light client. This is true for
  every option below; it is a property of light clients, not a defect of smoldot.

The Substrate-native alternative (a full `sc-light`/`sc-client-light` GRANDPA warp client) was
considered and rejected: those crates are node-service machinery, not an embeddable library, and
would drag the Substrate workspace's internals into a frozen component's binary — the opposite of
ADR-044's "new framework" record. smoldot-light is the only pure-Rust, standalone-embeddable option
that verifies GRANDPA finality.

**(b) Reading finalized state from the operator's own full node.** The Agent queries
`chain_getFinalizedHead` + `state_getStorage` + `state_getRuntimeVersion` over JSON-RPC on a node
the operator runs and controls (loopback or local socket). ADR-044 §1 **explicitly allows this as
source 2**: *"The operator's own full node, over loopback or a local socket. The operator trusts its
own node; this adds no third party."* Weight: minimal — a JSON-RPC client (~300–500 lines with
tests; the Go bridge's `RPCClient` is the shape), no new heavy dependency (the Agent already has
`reqwest` for HTTP in `agent-executor`; a WS or HTTP JSON-RPC call is trivial), no chain spec, no
wasmtime.

What it does **not** cover, stated without whitewashing:

- **It does not satisfy issue #228's first acceptance criterion literally.** That criterion reads:
  *"the Agent reads finalized chain state through an embedded light client that verifies GRANDPA
  finality, never by trusting an RPC endpoint's word."* Option (b) **is** trusting an RPC
  endpoint's word about what is finalized. A malicious or compromised node can lie about the
  finalized head and about storage contents; there is no GRANDPA verification anywhere. The Agent
  would still refuse a push whose hash doesn't match *the node's* claim of the lease — but a lying
  node can claim a fabricated lease (it chooses the definition/image pair whose
  `canonicalResourceHash` it then reports), tricking the Agent into running attacker-chosen
  workload on provider hardware. That is precisely ADR-038 §6's "dispatch to the wrong
  provider / tampered image" gap, only moved from a compromised Control Plane to a lying node.
- **Eclipse resistance is weaker.** ADR-044's threat model says finality verification is what makes
  a malicious boot node survivable; without it, peer control is total.
- It does not, on its own, close #228: the AC demands the light client. Shipping (b) as the whole
  of Phase A would mean closing #228 with a named residual against its own acceptance criteria —
  which needs the owner to amend the AC or the ADR, not a design doc to paper over.

What (b) legitimately delivers: the ADR-044 §1 source-2 configuration, for operators who prefer to
run a node rather than carry the light client in the Agent, and — importantly — a **cheap,
testable first transport** for the check logic itself (§3's checks are transport-agnostic; only the
read layer differs).

**(c) Hybrid.** Two readings, judged separately:

- **(c1) "(b) for Phase A, (a) as a follow-up inside #228."** Rejected as the shipping plan: it
  ships the option that does not meet AC #1, defers the one the ADR makes the default, and inverts
  ADR-044 §1's order of allowed sources. It would require the owner to accept a residual at #228
  close. Not recommended.
- **(c2) "Both sources behind one interface; light client default."** Phase A implements a single
  `ChainVerifier` seam (finalized reads of the three storage items + runtime-version gate + lag
  gate) with **two transports**: `smoldot-light` (default — satisfies AC #1 and ADR-044 §1 source
  1) and `operator_node` (allowed — ADR-044 §1 source 2, documented trust anchor, loopback/local
  socket enforced per the ADR's wording). All four checks, the confirmation flow, the lag gate and
  the refusal contract are written once against the seam and are identical for both transports.

### 2.2 Recommendation: (c2)

**Recommendation: option (c2)** — Phase A ships the embedded `smoldot-light` client as the default
chain source, with the operator's own full node as an explicitly configured secondary source, both
behind one `ChainVerifier` interface.

Reasoning against the two documents that bind this work:

- **Against issue #228's ACs:** AC #1 (*embedded light client verifying GRANDPA finality*) is
  satisfied by the default transport, literally. AC #2 (*watches leases naming its own account,
  deploys only on finalized leases*) is transport-agnostic — both sources read finalized state
  through the same seam, and the light client's reads are finality-verified. The E2E ACs (forged /
  unfinalized lease refused, restart resumes) are satisfiable and testable on either transport, and
  the test suite runs the default one. Shipping (c2) means #228 closes with **no** residual against
  AC #1; shipping (b) or (c1) would close it with one.
- **Against ADR-044 §1:** the ADR's order of allowed sources is (1) embedded light client,
  (2) operator's own node, and forbids remote RPC endpoints run by others. (c2) implements exactly
  that order: default = source 1; source 2 is available but fenced (loopback/local socket,
  documented trust anchor, never a third party's endpoint). It also honors §Consequences' named
  dependency (smoldot-light) rather than deferring it.

The cost of (c2) over (b): the smoldot-light dependency tree (wasmtime included), the chain-spec
plumbing, and the tokio bridge — all bounded, all in one new crate (§3.5), all inside `provider-agent/`
so the frozen component boundaries are untouched. The cost of (c2) over (a)-only: a second, small
transport implementation (~few hundred lines) that buys ADR-044 §1 source-2 compliance and a
testable seam. Neither cost is a reason to prefer (c1), which buys nothing the ACs don't require.

**Honest residual of (c2), named:** the write path (extrinsic submission) always goes through a
full node's JSON-RPC, because no light client submits extrinsics (§2.1a). The node cannot forge a
confirmation (the extrinsic is provider-signed; the Agent re-reads the marker from its own verified
finalized state before acting on it), but the Agent is dependent on *a* reachable full node for
writes — the same bootstrap dependency ADR-043 §8 already names for the light client itself.

---

## 3. The four pre-deploy checks (ADR-044 §3)

### 3.1 Insertion point

**File and function (exact):** `provider-agent/crates/agent-api/src/lib.rs`,
`impl provider_agent_service_server::ProviderAgentService for AgentGrpcServer`, method `deploy`
(`:435`). The chain verification runs **after** the existing disconnect gate (`:447`) and **before**
the `AgentEvent::CmdDeploy` is sent onto the event bus (`:461`) — i.e. strictly before the executor
is called, for both runtimes.

Why here and not inside the executors:

- It is the single point both runtimes pass through (`RoutingExecutor` dispatches to
  `DockerExecutor`/`VmExecutor` downstream, `agent-cli/src/main.rs:202,213`); putting the checks in
  either executor would duplicate them and miss the other.
- It matches ADR-044 §3's own wording ("before the executor is called") and the handler's existing
  refusal discipline — the disconnect gate is already a `FAILED_PRECONDITION` with an explicit
  message at exactly this spot; the chain gates join it rather than inventing a new error channel.
- The handler is async and already budgets 60 s for the deploy round-trip; the chain verification
  gets its own bounded sub-budget (§3.4) so a stalled chain view can never consume the deploy
  budget silently.
- `AgentGrpcServer` already takes injected collaborators (`disconnect_state`,
  `agent-api/src/lib.rs:206-218`); it gains one more: `chain: Arc<dyn ChainVerifier>` (built in
  `agent-cli/src/main.rs` from config; `None`/noop when `chain_mode = off`).

Ordering inside `deploy`: disconnect gate (unchanged, ADR-028/ADR-044 §5 keeps the Control Plane
gate in Phase A) → **check 0 readiness gate** → **checks 1–4** → `CmdDeploy`. `stop` stays exempt,
as in ADR-028 and ADR-044 §5.

### 3.2 Check 0 — chain readiness (gate, not one of the four)

Before any check reads chain state, the verifier must be trustworthy:

1. **Synced:** the light client (or operator node) reports a finalized head; no head = refusal.
2. **Lag gate (ADR-044 §5):** the finalized head is not more than `MaxFinalityLag` = 20 blocks
   behind what peers announce, and not older than the wall-clock bound. Note the repo's testnet
   block time is **3 s** (`control-plane/internal/orchestrator/worker.go:197`
   `blockTime: 3 * time.Second`), so 20 blocks ≈ 1 minute, not the ADR's "about 2 minutes at
   6-second blocks" — the block count is kept (the ADR says it is tuned at implementation), the
   wall-clock reading is corrected in docs (§8, J8).
3. **Runtime version exact-match:** the finalized runtime's `spec_version`/`transaction_version`
   equal the set this Agent build was compiled for — the same exact-match rule as
   `networkvalidatorregistrar.go:243` (`supportedSpecVersion = 4`, `supportedTransactionVersion =
   2` at `registrar.go:55-56`), extended to the Agent per ADR-044 §1. Mismatch = refuse and report
   degraded, never silently continue.

Any readiness failure: `FAILED_PRECONDITION`, check name `chain_readiness`, logged with the reason
class (no secrets). This gate is also what makes "lease not yet finalized" (ADR-044's required test
list, item 2) a refusal rather than a hang: reads always target the verified finalized head.

### 3.3 Checks 1–4, in ADR-044 §3's order

All reads are **finalized-state only** (the verifier's finalized head hash is the block argument of
every `state_getStorage`), never best-block — ADR-044 §2's rule, and what makes a reorg unable to
invalidate a decision already made.

**Check 1 — `lease_authorized`.** Read `pallet-lease::Leases[lease_id]` at the finalized head:

- exists (`OptionQuery`; absent = refusal `lease_absent`);
- `provider` equals this Agent's on-chain account (32-byte identity key — §1.2); mismatch =
  refusal `lease_provider_mismatch` (this is the compromised-Control-Plane-pushes-another-provider's-
  lease case, ADR-044's threat table row 2);
- `state == Active` — **only `Active` authorizes deployment.** Justification: both lease paths pass
  the bridge's `EnsureLeaseActive` before the orchestrator reaches DEPLOYING (`worker.go:308` on
  main; `worker.go:303` on slice 1b), so every legitimate push finds an Active lease; a `Created`
  lease at deploy time means the push preceded activation or is forged — refusing is the strict,
  fail-closed reading of "a state that authorizes deployment" (ADR-044 §3 check 1), and the state
  machine allows no other deployment-authorizing state (`Created → Active → {Completed, Expired,
  Disputed}`, `blockchain/pallets/lease/src/lib.rs:178-182`);
- the current finalized block number is before `lease.end` (refusal `lease_expired`). `lease.start`
  is logged but not enforced (a legitimate lease is always started before activation; enforcing it
  would only add a clock-skew refusal axis — §8, J9).

**Check 2 — `resource_hash_bound`.** Recompute
`sha256("openinfra-resource-v1\0" || workload_definition || 0x00 || image)` — the exact
`canonicalResourceHash` formula (`worker.go:807-816`, §1.2) — and compare to the lease's
`resource_hash`. Fail-closed rules:

- `workload_definition` **empty → refusal** (`workload_definition_missing`). The field is the
  hashed bytes; an empty value can never match a real lease (the lease's `resource_hash` was
  computed over real definition bytes), but failing closed on empty makes the contract explicit and
  matches PR #238's field doc ("fail closed when empty").
- **The hashed `image` is runtime-dependent** — verified subtlety: for VM-flavored workloads the
  orchestrator sets `request.Image = ""` and puts the qcow2 reference in
  `request.vm.vm_image_url` (`worker.go:366-369`), while the lease's `resource_hash` was computed
  over `item.Image` = that same qcow2 reference (`worker.go:281,368`). So:
  - `RUNTIME_CONTAINER` (and `RUNTIME_UNSPECIFIED`, which the Agent treats as container): hash
    `request.image`;
  - `RUNTIME_VM`: hash `request.vm.vm_image_url`, and require `request.image` to be empty — a
    non-empty `image` on a VM request is an inconsistent request a compromised pusher could use to
    desynchronize the hashed field from the executed field; refuse (`vm_image_field_inconsistent`).
  A mismatch = refusal `resource_hash_mismatch` (the tampered-image / tampered-definition case,
  ADR-044's threat table row 3). This binds the image **and the full definition** (requirements,
  constraints, profile, duration) to what the chain recorded.
- `scheduling_block_hash` (field 11): when present must be exactly 32 bytes (PR #238's wire
  contract); the Agent logs it for audit correlation but does **not** make it a refusal criterion
  in Phase A — PR #238's own field doc scopes it as "audit correlation, not Agent-verified", and
  verifying "the referenced block finalized and scheduled this lease" is a deeper check left as an
  open question (§8, OQ4). Absent → allowed (off-chain-path leases have no scheduling block); the
  log records which path the lease came from.

**Check 3 — `limits_within_commitment`.** The limits the Agent will enforce must not exceed what
was committed:

- against the **definition**: `limits.cpu_cores ≤ definition.requirements.cpu`,
  `limits.memory_mb ≤ definition.requirements.ram_mb`, and when the definition declares a bandwidth
  requirement, `limits.egress_mbps ≤ requirements.bandwidth.egress_mbps` (the definition is
  protobuf-decoded by the Agent — `prost` is already a dependency; the encoded bytes from field 10
  are exactly what `proto.Unmarshal`/`prost::Message::decode` consumes, the same bytes Go hashed);
- against the **on-chain commitment**, for leases that have a `ScheduledLeases[lease_id]` record
  (on-chain-scheduled path): `limits` no larger than the record's committed `cpu`/`ram`/`storage`.
  Unit note (verified): the record stores `cpu` in **millicores** (`u32`,
  `BoundedRequirements.cpu_millicores`, A1 branch `:176-179,640`) while `limits.cpu_cores` is a
  float core count — compare `round(cpu_cores × 1000) ≤ record.cpu` with the rounding documented in
  code and tested (§8, J7); `ram_mb`/`storage_gb` compare directly. A lease with no scheduling
  record (off-chain path) is bounded by the definition alone.

Exceeding either bound = refusal `limits_exceed_commitment`. (The Agent's own policy ceilings —
`max_cpu_cores` etc., `agent-executor/src/lib.rs:1046-1071` — remain enforced by `deployment()`
downstream; check 3 is the *chain-commitment* bound, not a replacement.)

**Check 4 — `no_foreign_confirmation`.** Restart safety (ADR-044 §3 check 4 + §6): the lease must
have no recorded confirmation for a **different** deployment of this Agent.

- Read `pallet-scheduling::DeployConfirmations[lease_id]` at the finalized head (`ValueQuery`,
  `0 = unconfirmed`, A1 branch `:436-438`).
- If unconfirmed (`0`): nothing recorded on-chain; the local sled check below is the only bound.
- If confirmed (`≠ 0`): the Agent's local state must already hold the record that was confirmed —
  a `WorkloadRecord` with this `lease_id` whose `phase` is a running/capacity-consuming one
  (`local_state.rs:49-61`). A confirmed lease with **no** matching local record means the
  confirmation belongs to a deployment this Agent process cannot see (lost state, or another
  deployment) → refusal `confirmation_without_local_record` (fail-closed; never deploy a second
  time for an already-confirmed lease).
- Local uniqueness: at most one `WorkloadRecord` per `lease_id`. A push whose `workload_id`
  differs from the record already bound to this `lease_id` → refusal `lease_already_deployed`
  (one lease ↔ one workload; the orchestrator's own lifecycle guarantees this, so a violation is
  either a forgery or a state-corruption signal). A push with the **same** `workload_id` is the
  legitimate retry case: it proceeds, and the executor's existing idempotency
  (`reserve_workload` → `Reservation::Existing` → inspect/reconcile, `agent-executor/src/lib.rs
  :1438-1470`) makes it a no-or-reconcile, never a second container.

### 3.4 Refusal contract (all checks)

- gRPC status `FAILED_PRECONDITION` — the same code the disconnect gate uses
  (`agent-api/src/lib.rs:447-451`) — with the message carrying the **check name** and the
  `lease_id`/`workload_id` only. Nothing secret: no key material, no definition bytes, no peer
  addresses in the response.
- Every refusal is logged (`tracing`, matching the crate's existing style) with: check name,
  `lease_id`, `workload_id`, refusal class, and the finalized block number the reads were made
  against (audit trail: "refused X against finalized head H").
- **No silent fallback**: a verification that cannot complete (chain unreachable, timeout, decode
  error, version mismatch) is a refusal, never a pass — ADR-044 §3's "no silent fallback to
  trusting the push", AGENTS.md's "never report a successful deployment before authoritative
  confirmation".
- Bounded sub-budget: the whole verification (checks 0–4) runs under one bounded timeout
  (proposed: 10 s, well inside the handler's 60 s deploy budget); expiry = refusal
  `chain_readiness`/`verification_timeout`, never a hang and never a pass.

### 3.5 Where the code lives

A new crate **`provider-agent/crates/agent-chain`** (a crate inside the existing frozen component,
not a new component — consistent with the per-concern crate layout `agent-core`/`agent-api`/
`agent-executor`/`agent-inventory`/`agent-cli`):

- `verifier.rs` — `ChainVerifier` trait: `finalized_head()`, `read_lease(lease_id)`,
  `read_scheduled(lease_id)`, `read_confirmation(lease_id)`, `runtime_version()`, `lag_status()`;
  plus the four check functions themselves (pure logic over decoded records + the recomputed hash),
  so they are unit-testable without any node.
- `codec.rs` — hand-rolled SCALE: compact-uint encode/decode, the two storage-key derivations
  (`twox128("Leases") ++ blake2_128Concat(lease_id)` etc. — same construction as the Go bridge's
  `mapStorageKey`/`twox128`, `registrar.go:583-598`), fixed-layout decode of `Lease`
  (32+32+32+4+4+1 bytes), `SchedulingRecord` (32+32+4+8+8+4), `DeployConfirmations` (4-byte block
  number at the finalized head's storage), and the generic-extrinsic builder + signing payload
  (§4.2). Golden test vectors cross-checked against the Go bridge's encoders.
- `source_light.rs` — smoldot-light transport (default): chain spec load, client lifecycle, tokio
  bridge, JSON-RPC over the light client's own verified state.
- `source_operator.rs` — operator-node transport: JSON-RPC (HTTP or WS) to a loopback/local-socket
  endpoint (§6), same trait.
- `submit.rs` — the confirmation submitter (§4): nonce fetch, sequential single-flight queue,
  `author_submitExtrinsic`, finality wait, restart rescan hook.
- `config` — `ChainSettings` added to `AgentConfig` (`agent-core/src/lib.rs:10-16`): `chain_mode`
  (`off` default / `verify` / `pull`—pull reserved for Phase B, rejected explicitly if set),
  `source` (`light_client` default / `operator_node`), `chain_spec_path`, `submit_endpoints`,
  `operator_node_endpoint` (loopback-validated), `supported_spec_versions`, `max_finality_lag`
  (default 20), `verification_timeout_secs`.

Dependency direction: `agent-chain → agent-core` (identity for signing, config types);
`agent-api → agent-chain` (trait object injected into `AgentGrpcServer`); `agent-cli` constructs
everything. `agent-executor` is **not** touched by the checks (they run before it), except that the
restart rescan (§4.4) reads `LocalState` — which lives in `agent-core`, so no new edge.

---

## 4. The `confirm_deployed_by_provider` flow

### 4.1 Trigger and ordering

ADR-044 §3: "After `RUNNING` is confirmed locally, the Agent submits
`confirm_deployed_by_provider` itself. It keeps reporting to the Control Plane as today."

Concretely, in `AgentGrpcServer::deploy` (`agent-api/src/lib.rs:435`): when the executor returns
`Ok(container_id)` — which happens only after the engine's own start + inspect confirmed the
container running (`agent-executor/src/lib.rs:1505-1511`), with `phase = Running` persisted before
the return (`:1537-1539`) — the handler:

1. enqueues the confirmation on the submit queue (§4.2) — **asynchronously**; the gRPC response
   goes back to the Control Plane immediately (the push path's latency and success semantics are
   unchanged, ADR-044 §3's "keeps reporting as today");
2. the ordering ADR-044 §6 requires is already satisfied: the executor persisted the
   `lease_id → container` record **before** returning (`store_workload` inside `deploy()`,
   `agent-executor/src/lib.rs:1430` ff.), so the submission can never precede the durable mapping.

The Control Plane side is unchanged: `MarkRunning` (`worker.go:442`) still happens on the gRPC
success path; the chain marker no longer depends on any Control-Plane relay (nothing on `main`
calls `confirm_deployed` today — verified; the root-gated extrinsic exists on the stacked branch
for the transition release only, ADR-044 §8).

### 4.2 Signing and submission path (how the Agent reaches a node)

The Agent has **no** chain network path today (§1.3); Phase A creates exactly one, bounded by
ADR-044 §1's allowed sources:

- **Reads** go through the configured source (§2.2): the embedded light client (default) or the
  operator's own node.
- **Writes** (the only write Phase A makes) go over JSON-RPC `author_submitExtrinsic` to a
  configured **submit endpoint** — a full node the operator trusts for *reachability*: one of the
  chain's own full nodes (the testnet's alice/bob/charlie,
  `deployments/local/blockchain-testnet/docker-compose.yml:27-90`) or the operator's own node. The
  node cannot tamper: the extrinsic is signed by the provider key, and the Agent never believes the
  node's word about the result — it re-reads `DeployConfirmations[lease_id]` from its own verified
  finalized state (§4.4). This mirrors ADR-043 §1's Portal rule in miniature: relay of something
  signed by its owner, never a signature for another party, never a source of fact.

Extrinsic construction (Rust, mirroring the Go bridge byte-for-byte — `registrar.go:490-513`):

- call = `pallet-scheduling` index ++ `call_index(4)` ++ compact(`lease_id: u64`) — the pallet/call
  indices are fixed by the runtime's construct-runtime ordering and pinned by the
  `supported_spec_versions` exact-match gate (a runtime upgrade that reorders them fails check 0,
  never mis-encodes);
- `extra` = Immortal era (0x00) ++ compact(nonce) ++ compact(tip = 0 today — the runtime is feeless,
  ADR-032 §1 / ADR-044 §7; ADR-046 §2's duty refund makes the first confirmation free once
  implemented, so the tip path stays a no-op placeholder);
- implicit tail = `spec_version` ++ `transaction_version` ++ genesis hash ×2, blake2b-hashed over
  the payload when > 256 bytes, Ed25519-signed with the **existing identity key**
  (`agent-core/src/identity.rs:21-22` — the same key the bridge registered, §1.2);
- nonce from `system_accountNextIndex` at the finalized head (smoldot supports it,
  `methods.rs:444`; the operator-node source uses the node's RPC);
- **single-flight queue**: one extrinsic in flight per account at a time (sequential nonce), with
  bounded retries and backoff. Phase A's write set is one extrinsic per lease (§2 of ADR-044), so
  the queue is tiny by construction — the Agent is not a spam vector (ADR-044 §2).

Genesis hash: taken from the chain spec / `chain_getBlockHash(0)` and bound into every signature —
a signature from one network cannot replay on another (ADR-044 §7's domain-binding point).

### 4.3 `MaxFinalityLag` = 20 — what exactly is lagged

Two distinct lag concepts, kept separate (the ADR conflates them if read quickly):

1. **Readiness lag (ADR-044 §5, check 0):** how far behind the Agent's *verified finalized view*
   is from what its peers announce (and from wall clock). This gates **new work**: a push arriving
   while the view is stale is refused (`chain_readiness`), because a stale view could miss a
   lease's activation, its `end`, or a confirmation — acting on it would be acting on a guess.
   `MaxFinalityLag` = 20 blocks; at the testnet's 3 s blocks (`worker.go:197`) that is ~1 minute
   (§8, J8). The light client measures this natively (finalized-head subscription vs. peer-announced
   heads); the operator-node source measures it as finalized-head age vs. the node's own
   `chain_getHeader` height + wall-clock bound.
2. **Confirmation finality wait (§4.4):** after submitting, how long the Agent waits for *its own*
   extrinsic's block to finalize before reporting the confirmation as pending (retry/degraded).
   This is a retry parameter, not a refusal gate — a slow finality never refuses a running
   workload; it only delays the marker. Same constant (20 blocks) as a starting point, tuned at
    implementation per ADR-044 §5.

### 4.4 Idempotence and restart

- **On-chain idempotence:** the extrinsic is an Ok no-op for an already-confirmed lease, keeping
  the first confirmation's block (A1 branch `:761-765`) — a lost-response retry can never
  double-report.
- **Verification of the result:** after submission, the Agent waits (bounded, §4.3 concept 2) and
  re-reads `DeployConfirmations[lease_id]` from its **own verified finalized state**; only a
  non-zero marker read this way counts as confirmed. The submit node's response is never the
  evidence.
- **Restart resume (no new sled state):** sled is durable, so after a crash the Agent scans its
  `WorkloadRecord`s (`local_state.rs:142`): for every record in a running/capacity-consuming phase
  with a `lease_id`, it reads `DeployConfirmations[lease_id]` at the finalized head — `0` and the
  lease still Active ⇒ resubmit the confirmation (idempotent, §4.4 bullet 1); non-zero ⇒ already
  confirmed, nothing to do. This is ADR-044 §6's "resumes confirmations not yet recorded on-chain"
  and #228's E2E "restart resumes from chain state", with the chain — not a local flag — as the
  source of truth for confirmation state. A killed Agent between local `RUNNING` and the
  extrinsic therefore confirms **exactly once** after restart (ADR-044's required test 7).
- **Terminal-lease cleanup on restart:** the same scan stops containers whose lease has reached
  `end` or a terminal state at the finalized head (`Expired`/`Completed`/`Disputed`, or
  finalized ≥ `end`) — ADR-044 §6's third restart duty. The existing wall-clock
  `lease_end` enforcement (`agent-executor/src/lib.rs:1320` `enforce_lease_expiry`,
  `vm/mod.rs:500-544`) keeps working unchanged as the disconnected-mode backstop; the chain-state
  scan is the additional, authoritative pass that only runs when `chain_mode ≠ off`.
- **`chain_mode = off`:** none of §4.2–§4.4 runs; behaviour is byte-identical to today (ADR-044
  §8's release-N posture and required test 9).

---

## 5. Dual mode for one release (push verified; pull is Phase B)

ADR-044 §8 and #228's dual-mode AC: during the transition an Agent accepts a pushed `DeployRequest`
**only if** it matches a finalized lease naming that Agent, and push and pull must be idempotent on
`lease_id` (a workload seen by both paths deploys exactly once).

**Phase A = the verified-push half.** `chain_mode: off | verify` (`pull` is rejected as
unimplemented — explicit, never silently treated as `verify`). In `verify`, every push passes
§3's gates; the executor's existing `lease_id`/`workload_id` idempotency (§3.3 check 4,
`agent-executor/src/lib.rs:1438-1470`) is the seam Phase B will reuse.

**The Phase A/B boundary, named:**

| Concern | Phase A (this design) | Phase B (ADR-044 §4, later) |
|---|---|---|
| Trigger | Control Plane push (mTLS, unchanged) | + watch finalized `WorkloadScheduled`/`Leases` events naming this Agent; Agent starts deployment itself |
| Spec source | the push (verified by checks 1–4) | untrusted (any source), verified by the same check 2 |
| Idempotency key | `lease_id`/`workload_id` via sled + executor | same seam — pull and push for one `lease_id` land on one `reserve_workload`/record, hence one deployment |
| Failure reporting | existing orchestrator retry/timeout | provider-signed failure report (shape = ADR-044 §2's open item) |
| Control Plane dependency | still required (push + ADR-028 gate) | dropped for the pull path |

The design choice that makes the boundary safe: **nothing in Phase A is pull-specific.** The
verifier, the checks, the confirmation submitter and the sled mapping are all keyed on `lease_id`
and finalized state, so Phase B adds a trigger and a spec-fetch path on top — it does not rewrite
the verification. #228's "push+pull deployed once" E2E is therefore only fully testable in Phase
B; Phase A's E2E covers its half (forged/unfinalized refused, push-without-lease refused, restart
resumes — §7 slice 3).

Rollout per ADR-044 §8: release N ships `verify` available, default `off`; release N+1 defaults
`verify`; rollback is a config change back to `off`, no runtime authority re-granted.

---

## 6. Eclipse resistance and trust anchors

- **Multiple boot peers.** The light client's peer set comes from the chain spec's boot-node list
  (the testnet spec carries alice/bob/charlie — `deployments/local/blockchain-testnet/docker-compose
  .yml:64,84` bootnodes; the Agent's config points at a chain-spec JSON exported from
  `blockchain/node/src/chain_spec.rs:28`). Eclipse requirement of #228 ("multiple boot peers"):
  the Agent is configured with a spec listing ≥ 2 independent boot nodes, and the docs say so;
  smoldot's own peer management then keeps connections across them. A single malicious boot peer
  can withhold or delay — the lag gate (§4.3) turns that into an explicit refusal — but cannot
  forge finality, because justifications are verified against the authority set (§2.1a).
- **The boot-node list is a documented trust anchor for reachability only** (ADR-044 §1's exact
  wording; ADR-043 §8's bootstrap note). This is written into the config file comments and
  `deployments/provider-agent.md`, not just the ADR.
- **Operator-node source fencing.** When `source = operator_node`, the endpoint must be loopback or
  a local socket (ADR-044 §1 source 2's wording — "over loopback or a local socket"); a remote
  endpoint is refused at config load, never at runtime. Rationale: the ADR's permission is
  control-based ("the operator trusts its own node; this adds no third party"), and loopback/local
  socket is its enforceable form. The dev Compose stack uses the `light_client` source against the
  testnet peers anyway; a provider wanting the operator-node source runs their own node where the
  Agent runs (§8, OQ5 covers the compose-topology nuance).
- **Never a third party's RPC.** No configuration path points the Agent at a Control-Plane- or
  Portal-run RPC endpoint — ADR-044 §1's prohibition, enforced by the fencing above and by the
  docs. The Control Plane remains reachable only on the mTLS gRPC push path (ADR-027, unchanged).
- **Runtime drift as eclipse-adjacent failure:** a node (or light-client peer set) serving a
  different `spec_version` fails check 0 (§3.2) — the Agent refuses rather than acting on state it
  cannot interpret (ADR-044 §1's runtime-compatibility rule, required test 8).

---

## 7. Implementation plan (reviewed slices)

### 7.1 Stack dependencies (merge order — hard)

The slices below touch **only** `provider-agent/`, `tests/`, `docs/`, `deployments/`. They depend
on this chain, which must merge first (the task's "1a→1b→A1→#238"):

1. **Slice 1a** — `feat/onchain-scheduling-slice-1a-resource-market` (PR #218, open): zone/VM
   capability on-chain + capacity ledger.
2. **Slice 1b** — `feat/onchain-scheduling-slice-1b-pallet-scheduling` (no PR yet):
   `pallet-scheduling` + runtime wiring — provides `ScheduledLeases`, `DeployConfirmations`,
   `LeaseCreator` bridge.
3. **A1** — `feat/scheduling-confirm-deployed-by-provider` (no PR yet, stacked on 1b): the
   `confirm_deployed_by_provider` extrinsic (§1.2) — the write Phase A submits.
4. **#238** — `feat/deploy-request-verification-fields` (open): `DeployRequest.workload_definition`
   (10) + `scheduling_block_hash` (11) + the provider-agent exhaustive adaptation (`fdb2c0a`) — the
   fields check 2 consumes.

Phase A slices stack on #238's branch state (the fields exist there); none of them modifies
`protocol/` or `blockchain/` — if a slice discovers it needs a protocol/runtime change, that is a
stop-and-rescope signal, not a silent expansion.

### 7.2 Slice 1 — chain access layer (`agent-chain` crate)

**Files (new/changed):** `provider-agent/crates/agent-chain/` (whole crate: `verifier.rs`,
`codec.rs`, `source_light.rs`, `source_operator.rs`, `lib.rs`, `Cargo.toml`);
`provider-agent/crates/agent-core/src/lib.rs` (`ChainSettings` + defaults);
`provider-agent/Cargo.toml` (workspace member); `provider-agent/Cargo.lock` (smoldot-light +
transitives — the only lockfile churn in the plan); `provider-agent/crates/agent-cli/src/main.rs`
(config load + verifier construction, still unused by `deploy` — `chain_mode` stays `off`).

**Contents:** the `ChainVerifier` trait and both transports; SCALE codec + storage keys + golden
vectors cross-checked against the Go bridge's encoders (`registrar.go:583-620`); spec-version
exact-match gate; lag gate; chain-spec loading and genesis-hash binding; tokio bridge for
smoldot-light; operator-node endpoint fencing (loopback/socket only).

**Tests (slice 1):** codec golden vectors (incl. cross-language vector from the Go bridge's
`signCall` output shape); storage-key derivation vectors; `Lease`/`SchedulingRecord`/
`DeployConfirmations` decode (incl. malformed-input refusals); spec-version mismatch refusal; lag
gate refusal/lift; operator-node fencing refusal; smoldot-light integration test against the local
testnet: warp-sync from boot peers and read a finalized `Leases` entry, and a peer serving an
invalid justification is rejected (ADR-044's required test 1); wasmtime build-weight measurement
recorded in the PR (§8, J2).

**Boundary:** no `deploy` behaviour changes; `chain_mode = off` remains the only mode, so merging
this slice changes nothing observable.

### 7.3 Slice 2 — the four checks + confirmation flow

**Files:** `provider-agent/crates/agent-api/src/lib.rs` (inject `chain: Arc<dyn ChainVerifier>`
into `AgentGrpcServer` `:206-218`; run check 0 + checks 1–4 in `deploy` between `:447` and
`:461`; refusal contract §3.4; enqueue confirmation on success);
`provider-agent/crates/agent-chain/src/submit.rs` (single-flight queue, nonce,
`author_submitExtrinsic`, finality wait, restart-rescan entry point);
`provider-agent/crates/agent-cli/src/main.rs` (wire `chain_mode`, spawn the confirmation worker +
restart-rescan task); `provider-agent/crates/agent-core/src/local_state.rs` (read-only scan
helpers if needed — no schema change).

**Tests (slice 2):** each refusal named and distinct — lease absent; lease for another provider;
lease not Active; lease past `end`; `workload_definition` empty; `resource_hash` mismatch (tampered
image; tampered definition); VM field-inconsistency; limits above definition requirements; limits
above committed capacity (millicores rounding cases); confirmed-lease-without-local-record;
lease-already-deployed-to-another-workload (ADR-044's required test 2, item by item); success path:
a matching push deploys and `confirm_deployed_by_provider` lands from the Agent's own account with
the same `DeployConfirmations`/`DeployConfirmed` shape as the root path (test 3); idempotent
retry; restart-rescan confirms exactly once after a kill between `RUNNING` and submission (test 7);
`chain_mode = off` behaves exactly as today (test 9); verification timeout refuses (no hang).

### 7.4 Slice 3 — rollout, E2E, docs

**Files:** `deployments/local/agent/` entrypoint + compose wiring (chain-spec volume,
`chain_mode: verify` opt-in for the dev stack, submit endpoint = testnet node);
`tests/e2e/suites/60-agent-chain-verify.sh` (+ `tests/e2e/lib/common.sh` helpers, `run.sh`
dispatch); `deployments/provider-agent.md` (trust-anchor documentation, §6);
`docs/228-phase-a-design.md` (this file — status updates only).

**Tests (slice 3, the #228 E2E ACs Phase A can carry):** forged/unfinalized lease refused
(E2E: a lease that exists only pre-finalization, or for another provider, is refused with its named
check); push-without-lease refused; restart resumes from chain state (kill the Agent between
`RUNNING` and confirmation, restart, confirm lands exactly once); `off`-mode equivalence against
the existing suites (00-happy-path et al. keep passing untouched). The "push+pull deployed once"
row is marked Phase B in the suite's own reporting (ADR-043 §2's row-by-row discipline: a partial
result is reported row by row, never as a single pass).

**Slice ordering rationale:** slice 1 is independently reviewable (a new crate + a config struct,
zero behaviour change); slice 2 is the security-critical one and gets the densest test review;
slice 3 is wiring + E2E. If slice 1 proves too large for one review, it splits at the transport
seam (codec+operator-node first, smoldot-light second) without changing slice 2's contract.

---

## 8. Judgment calls and open questions

### Judgment calls (made here, reversible, flagged for the main thread)

- **J1 — Recommendation is (c2), not (a)-only or (b)-only.** Both ADR-044 §1 sources ship behind
  one seam; light client default. §2.2. If the owner prefers minimal Phase A, dropping
  `source_operator` from slice 1 keeps (c2)'s contract intact (it is one transport of two).
- **J2 — Hand-rolled SCALE + exact-match version gate instead of ADR-044 §Consequences' "build-time
  metadata codegen."** The ADR's Decision text (§1) says the Agent "encodes calls and decodes
  storage from runtime metadata generated at build time". This design instead mirrors the Go
  bridge's hand-rolled SCALE (`registrar.go:490-513,583-620`) with the exact-match
  `spec_version`/`transaction_version` gate as the drift defence: smoldot exposes
  `state_getMetadata` for a future migration, and the Phase A storage surface is three fixed-layout
  items + one call — metadata codegen would add a codegen toolchain for a handful of structs, and
  the version gate already refuses any runtime that could have changed them. **This deviates from
  the ADR's wording and needs the owner's sign-off** (OQ2); if the owner requires literal metadata
  codegen, slice 1's codec module is the only piece that changes shape.
- **J3 — Only `Active` authorizes deployment** (check 1). Strictest reading; justified by both
  paths passing `EnsureLeaseActive` before dispatch (`worker.go:308` / 1b `:303`). If a future
  path ever deploys on a `Created` lease, this check must be revisited — named here so the
  revisit is deliberate.
- **J4 — Confirmation submission is asynchronous** (queue + restart rescan), not blocking the gRPC
  response: the push path's latency/success semantics stay exactly today's (ADR-044 §3 "keeps
  reporting as today"), and a slow finality never converts a successful deploy into a failure.
- **J5 — No new sled fields.** The chain's `DeployConfirmations` is the source of truth for
  confirmation state; the restart rescan derives everything from existing `WorkloadRecord`s. Less
  state, less drift; the cost is one finalized read per running record at restart (bounded by
  `max_workloads`).
- **J6 — `scheduling_block_hash` is audit-correlation only in Phase A** (logged, length-checked),
  per PR #238's own field doc. Not a refusal criterion (OQ4 asks whether it should become one).
- **J7 — Millicores rounding:** check 3 compares `round(cpu_cores × 1000) ≤ record.cpu`; the
  rounding rule is documented in code and unit-tested both ways (exact and 0.5-off). A
  float→int boundary that refused legitimate deploys would be a liveness bug; one that accepted
  over-commitment would be a security bug — the test pins it.
- **J8 — `MaxFinalityLag` stays 20 blocks** despite the testnet's 3 s block time making it ~1 min
  (the ADR's "2 minutes at 6-second blocks" premise doesn't match `worker.go:197`). The ADR says
  the value is tuned at implementation; slice 1's lag-gate tests are where the tuning lands.
- **J9 — `lease.start` not enforced** by check 1 (logged only): a legitimate lease is always
  started before activation; enforcing it adds a clock-skew refusal axis with no security gain
  (the `end` bound and the Active state are what authorize work).
- **J10 — New crate `agent-chain` inside `provider-agent/`**, not a new component: the frozen
  component boundaries (AGENTS.md) are untouched; this is the same per-concern layout the
  component already uses. ADR-044 §Consequences already records "provider-agent gains a chain
  client dependency".
- **J11 — smoldot-light's GPL-3.0-with-Classpath-exception is flagged, not decided here.** The
  repo has no root LICENSE and `blockchain` is Apache-2.0; adding a GPL dep to `provider-agent`
  is an owner call (OQ1). If the owner rejects it, there is no permissive pure-Rust GRANDPA-verifying
  light client to swap in — the fallback would be (b)-only Phase A with the AC residual named
  (§2.1b), which is why OQ1 gates slice 1's smoldot half.

### Open questions (for the main thread / owner)

- **OQ1 — License:** is `GPL-3.0-or-later WITH Classpath-exception-2.0` (smoldot/smoldot-light)
  acceptable inside `provider-agent`? (J11.) Blocks slice 1's light-client half; the
  operator-node half is unaffected.
- **OQ2 — Metadata codegen deviation:** accept J2 (hand-rolled SCALE + exact-match version gate)
  as consistent with ADR-044 §1's intent, or require an ADR erratum / literal metadata codegen?
- **OQ3 — AC #1 vs the dual-source plan:** confirm that shipping `smoldot-light` as the default
  with `operator_node` as an ADR-permitted fenced secondary satisfies #228's first acceptance
  criterion (this design's reading: yes for the default path; the AC's "never by trusting an RPC
  endpoint's word" is honoured by the default and by the fencing, and ADR-044 §1 source 2 exists
  precisely for the operator's-own-node case).
- **OQ4 — `scheduling_block_hash` depth:** keep it audit-correlation-only (J6), or should Phase A
  additionally verify the referenced block is finalized and its `ScheduledLeases` write is the
  lease's origin (a deeper provenance check, more reads, more refusal axes)?
- **OQ5 — Dev-stack topology vs the loopback fencing:** the Compose Agent container reaches the
  testnet nodes over the docker network (service names `alice`/`bob`/`charlie`), not loopback.
  This design has the dev stack use the `light_client` source (peers = testnet nodes via the
  chain spec), keeping `operator_node`'s loopback fencing literal. Confirm, or decide whether
  "operator's own node" should be read as control-based (any endpoint the operator attests) rather
  than topology-based.
- **OQ6 — Runtime follow-up (not Phase A):** `confirm_deployed_by_provider` currently does not
  check the lease's state/`end` (A1 `:750-770`) — confirming an expired lease still writes the
  marker. Harmless for Phase A (the marker records "was deployed"; the Agent only submits for
  Active leases it runs), but a runtime follow-up issue should decide whether the extrinsic should
  refuse terminal leases. Filed separately; no Phase A slice depends on it.
- **OQ7 — Fees sequencing:** Phase A ships feeless (no `pallet-transaction-payment` on `main`;
  ADR-046 accepted on its branch, PR #236, implements the free-duty refund). Confirm Phase A does
  not wait for #230's implementation — ADR-044 §7 already says feeless is acceptable on the local
  testnet and blocks only public-network *pull* before #230.

---

## 9. Issue #228 acceptance criteria → design mapping

| # | Acceptance criterion (#228) | Where this design satisfies it | Status in Phase A |
|---|---|---|---|
| 1 | Reads finalized chain state through an embedded light client verifying GRANDPA finality, never trusting an RPC endpoint's word | §2.2 (c2: smoldot-light default, verifies justifications against the authority set); §3.2 (all reads at the verified finalized head); §6 (no third-party RPC path) | Met by the default transport; `operator_node` secondary is ADR-044 §1 source 2, fenced (OQ3) |
| 2 | Watches `pallet-scheduling`/`pallet-lease` for leases naming its own account; deploys only on finalized leases | §3.3 check 1 (`Leases[lease_id]`, provider match, Active, before `end` — finalized only); event *watching* is Phase B's trigger (§5 boundary table), the read/verify machinery is Phase A's | Deploy-side met; event-watch half is Phase B by ADR-044 §4 |
| 3 | Signs its own acknowledgements on-chain; `RUNNING` recorded only after finalized confirmation | §4 (provider-key-signed `confirm_deployed_by_provider`, §4.2 signing; §4.1 RUNNING-first ordering; §4.4 chain-verified marker) | Met (AGENTS.md finality rule: local `RUNNING` first, then the chain marker, verified through the light client) |
| 4 | Dual mode for one release: push accepted only if it matches a finalized lease naming this Agent; push+pull idempotent on `lease_id` | §5 (verified push = Phase A; `lease_id` idempotency seam built in Phase A, executor-level; pull trigger = Phase B) | Phase A half met; "deployed exactly once across push+pull" is testable in Phase B (§5, §7.4) |
| 5 | Eclipse resistance: multiple boot peers, documented boot-node trust anchor | §6 (chain-spec boot list ≥ 2 peers; trust-anchor docs in config + `deployments/provider-agent.md`; lag gate turns withholding into refusal) | Met |
| 6 | ADR settles read/write sets and fees (coordinated with #230) | ADR-044 §2 already fixed the read/write sets (this design implements exactly them, §3.3/§4); fees: §1.2 + OQ7 (ADR-046 free-duty refund; feeless today, #230 gates public pull only) | Settled by ADR-044 §2/§7 + ADR-046; Phase A adds no new fee surface |
| 7 | E2E: forged/unfinalized lease refused; push-without-lease refused; push+pull deployed once; restart resumes from chain state | §7.4 slice 3 suite `60-agent-chain-verify.sh`: first, second and fourth rows are Phase A; third row reported per-row as Phase B (ADR-043 §2 discipline) | Phase A rows met in slice 3; push+pull row deferred to Phase B with named reporting |

---

## Verification

Read in full for this document: `docs/adr/044-agent-chain-access-and-pull-dispatch.md` (all
sections, esp. §1–§8 + threat model + tests), `docs/adr/043-control-plane-optional-end-state.md`
(§1–§3 + §7–§8), issue #228 via `gh issue view` (all seven acceptance criteria).

Checked against source, `main` at `3039cc5` unless noted:

- `provider-agent/crates/agent-core/src/identity.rs:3,21-22,71,77-80` (Ed25519 identity, sign);
  `provider-agent/crates/agent-core/src/local_state.rs:49-61,142,144,147,481` (WorkloadRecord,
  phases, reserve_workload); `provider-agent/crates/agent-core/src/lib.rs:10-16,59-61` (AgentConfig,
  ControlPlaneSettings).
- `provider-agent/crates/agent-api/src/lib.rs:175-176,206-218,435,447,461` (Executor trait,
  AgentGrpcServer, deploy handler, disconnect gate, CmdDeploy);
  `provider-agent/crates/agent-cli/src/main.rs:202,213` (RoutingExecutor construction, event loop).
- `provider-agent/crates/agent-executor/src/lib.rs:1016,1320,1430,1438-1470,1505-1511,1537-1539,
  1715,1755`
  (deployment(), enforce_lease_expiry, DockerExecutor::deploy, idempotent retry path, running
  confirmation, RoutingExecutor); `provider-agent/crates/agent-executor/src/vm/mod.rs:321,500-544,
  640` (VmExecutor::deploy, lease-expiry enforcement, Executor impl).
- `provider-agent/Cargo.toml`, `provider-agent/crates/*/Cargo.toml`, `provider-agent/Cargo.lock`
  (no substrate/smoldot/jsonrpsee dependency today — grep-verified); `.github/workflows/ci.yml
  :98,215` (Rust 1.98.0 pin); `Makefile:12,17,25` (fmt/lint/test targets).
- `control-plane/internal/orchestrator/worker.go:197,281,292,308,327,356,366-369,412,442,807-816`
  (block time, canonicalResourceHash call site, EnsureLeaseActive, DEPLOYING, request construction
  incl. VM field split, dispatch, MarkRunning);
  `control-plane/internal/blockchainbridge/registrar.go:55-56,328-346,393,490-513,515-524,583-620`
  (supported versions, submitSigned, EnsureActive, signCall, storage keys, twox128/compactUint);
  `control-plane/internal/blockchainbridge/rpc.go:134,150,172,182` (RPC methods);
  `control-plane/internal/blockchainbridge/networkvalidatorregistrar.go:243` (version gate).
- `blockchain/pallets/lease/src/lib.rs:51-57,63-70,86,152,166-186` (LeaseState, Lease, Leases,
  creation state, transitions).
- `protocol/proto/openinfra/agent/v1/agent.proto:82-158` (DeployRequest fields 1–9 on main);
  `protocol/proto/openinfra/shared/v1/shared.proto:107-147` (WorkloadDefinition, requirements,
  constraints).
- Branch `origin/feat/scheduling-confirm-deployed-by-provider` (= A1, head `7e4ba04`):
  `blockchain/pallets/scheduling/src/lib.rs:176-179,330-337,396-398,436-438,515-517,600-655,
  706-717,750-770` (BoundedRequirements, SchedulingRecord, ScheduledLeases, DeployConfirmations,
  NotTheScheduledProvider, schedule_workload commit path, root confirm_deployed,
  confirm_deployed_by_provider). Branch `origin/feat/onchain-scheduling-slice-1b-pallet-scheduling`
  (head `129dfe8`): same pallet + `control-plane/internal/orchestrator/worker.go:303`
  (EnsureLeaseActive on the on-chain path).
- PR #238 branch `feat/deploy-request-verification-fields` (commits `9636469`, `fdb2c0a`):
  `protocol/proto/openinfra/agent/v1/agent.proto` fields 10/11 + their doc comments
  ("fail closed when empty"; "audit correlation, not Agent-verified").
- External (cargo registry cache, versions as cached): `smoldot-light-0.17.2` (Cargo.toml:
  GPL-3.0-with-Classpath-exception, features, `Client::add_chain`/`json_rpc_request` API,
  examples/basic.rs), `smoldot-0.19.4` (`src/json_rpc/methods.rs:408-456` — supported RPC methods,
  no `author_submitExtrinsic`; `src/executor/vm.rs` wasmtime gating; edition 2024),
  `wasmtime-36.x` (already in repo via `blockchain`, PR #207).
- `deployments/local/blockchain-testnet/docker-compose.yml:27-90` (alice/bob/charlie topology,
  bootnodes, RPC ports); `deployments/provider-agent.md` (agent container posture);
  `blockchain/node/src/chain_spec.rs:16-46` (dev/local chain specs);
  `tests/e2e/suites/` (00,10,20,30,40,50 + `lib/common.sh`, `run.sh`);
  `docs/adr/045-tenant-identity-and-spec-delivery.md:83-93` (`openinfra-spec-v2` salted commitment
  — the ADR-044 §3 residual this design's check 2 does not yet cover);
  ADR-046 proposal text on `origin/docs/adr-046-fees-anti-spam` (§2 duty table naming
  `confirm_deployed_by_provider`, §5 first-confirmation refund, Status: accepted on branch).

Not re-verified here (taken from the ADRs' own Verification sections, which were checked against
source at their acceptance): ADR-038 §2/§6 internals; ADR-028 §2/§3 text.
