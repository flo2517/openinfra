# Phase A design — Agent chain access and pre-deploy verification (issue #228, ADR-044 §3)

**Status.** Design document only — no code is proposed or included here. It designs the Phase A
scope of [ADR-044](adr/044-agent-chain-access-and-pull-dispatch.md) (Accepted): the Provider Agent
gains chain access, and every pushed `DeployRequest` is verified against **finalized** chain state
before the executor runs. Issue #228 carries the implementation; this document is its design, split
into reviewable slices (§7).

**Implementation status** (updated per slice merges): slice 1 (§7.2) **merged** as #273 (`f296c56`);
slice 2 (§7.3) **merged** as #277 (`8f31cca`); slice 3 (§7.4 — rollout, E2E, docs) **merged** as
#278 (`7f54d53`). **Phase B** (ADR-044 §4 — pull dispatch: the finalized-chain watch loop, the
`chain_mode = pull` wiring, `lease_id` dual-mode idempotence, and the fail-closed abandon reusing
`abandon_unstarted_lease`) is **merged** (#280, with the doc fix #282); #276 landed as #284 and the
spec-delivery half (mailboxes, ADR-045) as #296/#297/#302/#307. What remains of #228 is live
evidence, not code: a full row-by-row run of suite 60 on a fresh stack (see ADR-044 Amendment 2).
This document is Phase A's design and carries no Phase B design content — Phase B's decisions
live in its PR body and in `deployments/provider-agent.md`. Named residuals carried
forward: **#274** (the node produces no light-sync checkpoint, so the light client syncs from RAW
genesis — the mode slice 1's live integration ran on — and the walk is slow on a long-lived chain;
node-side follow-up), plus slice 2's PR-body residuals (live-chain landing of its test 3 rides with
slice 3's E2E — now carried by suite 60's rows; bounded-attempts-exhausted confirmations wait for the
next restart's rescan; smoldot-light head-of-line blocking on an abandoned announced-head query; the
OQ6 terminal-lease interaction; the ADR-045 v2-dispatch seam).

**Written against** `origin/main` at `3039cc5` (ADR-045 accepted, PR #233). **Owner-review
corrections applied** (PR #243 review, `flo2517`) against `origin/main` at `df3a64c` — since the
first draft, slice 1a (#218), PR #238's proto fields, ADR-046 (#236), ADR-047 (#239 + Amendment 1,
#246), ADR-048 (#241) and the ADR-044 licence amendment (#245) merged. Every `file:line` claim was
verified against those refs; the full list is in §Verification.

**Scope guard.** No slice of this plan touches `blockchain/` or `protocol/`: the two additive
`DeployRequest` fields are merged on `main` (`960f64f`/#238), and the runtime extrinsic
(`confirm_deployed_by_provider`, A1) exists on its stacked branch and must merge first (§7.1).
This design also does not amend any ADR; where it deviates from an ADR's wording it says so
explicitly and defers to the owner (§8).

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

**The proto fields exist and are merged.** `DeployRequest` carried fields 1–9 on `main` at the time
of writing (`protocol/proto/openinfra/agent/v1/agent.proto:82`, ending at `security_context = 9`).
PR #238 (merged as `960f64f`) added the two additive fields ADR-044 §3 planned:
`bytes workload_definition = 10` (the exact encoded `WorkloadDefinition` bytes the Control Plane
hashed) and `bytes scheduling_block_hash = 11` (the finalized scheduling-decision block hash; the
PR description is explicit it is "audit correlation, not Agent-verified"), with the provider-agent
exhaustive adaptation (`fdb2c0a`). Phase A slices consume them directly (§7.1).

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

**Fees are already settled in direction.** ADR-046 (Accepted, merged as `5a96c44`/#236) makes the
first valid `confirm_deployed_by_provider` a **free duty refund** (§2's table and §5's refund list
explicitly name it). The runtime still has no `pallet-transaction-payment` **today**
(`blockchain/runtime/src/lib.rs:67`: "no fee mechanism (`pallet-transaction-payment` is deliberately
not a …)"; ADR-032's Status records its feeless mechanism as partly superseded by ADR-046), so
Phase A's single provider-scoped extrinsic per lease is feeless-acceptable on the local testnet
until #230's implementation lands; no public-network pull before that (ADR-044 §7).

### 1.3 What the Agent lacks today (the gap this design closes)

- No chain view: the `deploy` handler trusts the push after the disconnect gate
  (`agent-api/src/lib.rs:435-470`).
- No `workload_definition` consumer: fields 10/11 are on `main` (merged `960f64f`/#238) but no
  Agent code reads them yet.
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
`system_accountNextIndex`, `chain_subscribeFinalizedHeads`, `state_getMetadata` — **and to write**:
`author_submitExtrinsic` / `author_submitAndWatchExtrinsic` (`methods.rs:404-405`) and the
transaction-v1 equivalents `transaction_v1_broadcast` / `transactionWatch_v1_submitAndWatch`
(`methods.rs:510,513`). smoldot-light handles all four through its `transactions_service`, which
**gossips the transaction to the light client's peers over p2p**
(`smoldot-light-0.17.2/src/json_rpc_service/background.rs:860,888,2609`;
`smoldot-light-0.17.2/src/transactions_service.rs:111,215`). Writes therefore need **no full-node
JSON-RPC endpoint** in the default transport: submission has the *same* trust anchor as reads — the
chain spec's boot peers. (This corrects the first draft of this document, which missed the write
methods because they are declared in a macro DSL without string literals; owner review of PR #243
caught it. The Agent still never believes a peer's word about the *result*: §4.4's verify-by-re-read
rule is unchanged.)

The honest weight list:

- **wasmtime.** smoldot's default features include `wasmtime` (its only runtime-execution backend —
  `smoldot-0.19.4/src/executor/vm.rs` gates its JIT module on the feature; without a wasm engine
  smoldot cannot execute the runtime and cannot verify state roots). wasmtime is a large build and
  a large binary addition to the Agent. Mitigating fact: wasmtime 36.x is **already in this repo's
  dependency graph** (the `blockchain` workspace depends on it — PR #207 bumped it), so this is not
  a new framework for the repository, only for `provider-agent`. Exact build/binary numbers must be
  measured in slice 1 before the dependency is committed (§7.2).
- **License.** smoldot is `GPL-3.0-or-later WITH Classpath-exception-2.0`; the repo carries no root
  LICENSE file and `blockchain/Cargo.toml:19` declares Apache-2.0. This was an owner decision, not
  a technical one — **resolved: accepted** (ADR-044 Status-section licence amendment, merged
  `b7f8dbc`/#245; §8 OQ1/J11).
- **Toolchain.** smoldot/smoldot-light are edition 2024; CI pins Rust **1.98.0**
  (`.github/workflows/ci.yml:98,215`) — compatible (edition 2024 needs ≥ 1.85).
- **Runtime glue.** smoldot-light's `DefaultPlatform` is smol-based; bridging its JSON-RPC response
  streams into the Agent's Tokio runtime is a small adapter, not a framework change.
- **Chain spec management.** The Agent needs the testnet chain spec JSON (exportable from
  `blockchain/node/src/chain_spec.rs:28` `local_testnet_chain_spec`, id `openinfra-local`) and the
  genesis hash for extrinsic signing. Config-delivered, version-checked like the runtime versions.
- **What it does cover, corrected:** extrinsic submission. As verified above, smoldot-light submits
  transactions through its `transactions_service` (p2p gossip to the chain spec's boot peers), so
  the default transport needs no separate full-node RPC endpoint for writes. The one property that
  remains true for every option: the submitting peer only *relays* a provider-signed extrinsic, and
  the Agent verifies the *result* by re-reading `DeployConfirmations` from its own verified
  finalized state (§4.4) — a relay peer can drop or delay a transaction, never forge its effect.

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

**Honest residual of (c2), named (corrected per owner review):** with smoldot-light submitting
transactions itself (§2.1a), the default transport's reads *and* writes rest on the same anchor —
the chain spec's boot peers. The residual is therefore the one ADR-043 §8 already names for any
light client: the Agent needs *reachable* boot peers (an eclipse/withholding exposure the finality
verification bounds but does not remove — a peer network that withholds everything makes the Agent
refuse work via the lag gate, §4.3, not act on stale state). The `operator_node` source instead
submits over JSON-RPC to the operator's own node, which keeps the same control-based trust as its
reads. No configuration path trusts a third party's endpoint for either reads or writes.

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
  open question (§8, OQ4 — resolved audit-only, see below). Absent → allowed (off-chain-path leases
  have no scheduling block); the log records which path the lease came from.
- **Commitment versioning (ADR-045), versioned here in the body, not just a footnote.** Phase A
  verifies the `openinfra-resource-v1` hash above — that is the only commitment the current runtime
  carries. When ADR-045 lands, leases will instead commit the salted
  `spec_hash = sha256("openinfra-spec-v2\0" || spec_bytes)` over a `WorkloadSpec` carrying the
  definition, image, `runtime`, `vm`, `volumes`, `security_context` and a 32-byte salt
  (`docs/adr/045-tenant-identity-and-spec-delivery.md:83-93`). Check 2 must therefore **dispatch on
  the commitment version** (carried by the lease/DeployRequest contract at that point), verify with
  the matching formula, and **refuse an unknown version** — never guess. Without this dispatch the
  first tenant-signed lease would be refused `resource_hash_mismatch`: safe (fail-closed) but
  misleading, and it would silently strand the ADR-045 path. The v2 dispatch itself lands with
  ADR-045's implementation; Phase A ships the v1 branch plus the refusal-on-unknown rule's seam.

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
  time for an already-confirmed lease). **The recovery path, named:** an Agent that has lost its
  sled state refuses that confirmed lease *for good* — that is the intended fail-closed behaviour,
  and recovery is **not** a forced redeploy. It is the lease's natural end: the lease reaches
  `end`/a terminal state, and (if the workload still has demand) is rescheduled through ADR-038's
  reselection path, producing a fresh lease the resuming Agent verifies and deploys normally.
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
  submission through the configured source's channel (light_client: smoldot-light's built-in
  transactions service, §2.1a; operator_node: JSON-RPC `author_submitExtrinsic` to the operator's
  own node), finality wait, restart-rescan hook.
- `config` — `ChainSettings` added to `AgentConfig` (`agent-core/src/lib.rs:10-16`): `chain_mode`
  (`off` default / `verify` / `pull`—pull reserved for Phase B, rejected explicitly if set),
  `source` (`light_client` default / `operator_node`), `chain_spec_path`, `operator_node_endpoint`
  (loopback/local-socket-validated; carries that source's reads *and* writes),
  `max_finality_lag` (default 20), `verification_timeout_secs` -- **amended by #276**:
  `supported_spec_versions`/`supported_transaction_version` were REMOVED from `ChainSettings`; the
  expected runtime versions are build-time constants in `agent-chain`
  (`EXPECTED_SPEC_VERSION`/`EXPECTED_TRANSACTION_VERSION`), because the fixed decode layouts are
  valid for exactly one runtime and a config knob would let an operator retune the only defence
  against silent mis-decoding. The lag/staleness/timeout bounds remain configurable. There is
  **no separate `submit_endpoints` setting**: the `light_client` source submits through
  smoldot-light's transactions service over the same boot-peer anchor as its reads (§2.1a), and
  `operator_node` submits to `operator_node_endpoint` itself.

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
- **Writes** (the only write Phase A makes) follow the same source, with no separate endpoint
  configuration (corrected per owner review — §2.1a):
  - `light_client` (default): the Agent submits through smoldot-light's own JSON-RPC
    (`author_submitExtrinsic`, or `transaction_v1_broadcast`), whose `transactions_service`
    **gossips the signed transaction to the light client's p2p peers** — the chain spec's boot
    peers, the same trust anchor as the reads. No full-node RPC client exists on this path.
  - `operator_node`: JSON-RPC `author_submitExtrinsic` to the operator's own node
    (`operator_node_endpoint`, loopback/local socket; TLS per ADR-048 §2 where `wss://`/HTTPS —
    §6). The node only relays.
  In both cases the node/peer cannot tamper: the extrinsic is signed by the provider key, and the
  Agent never believes the relay's word about the result — it re-reads `DeployConfirmations
  [lease_id]` from its own verified finalized state (§4.4). This mirrors ADR-043 §1's Portal rule in
  miniature: relay of something signed by its owner, never a signature for another party, never a
  source of fact.

Extrinsic construction (Rust, mirroring the Go bridge byte-for-byte — `registrar.go:490-513`):

- call = `pallet-scheduling` index ++ `call_index(4)` ++ fixed-LE u64 `lease_id` (NOT compact --
  the pallet declares `u64` without `#[codec(compact)]`; the layout is pinned by the #276
  golden-byte fixtures) — the pallet/call indices are fixed by the runtime's construct-runtime
  ordering and pinned by the build-constant exact-match gate (`EXPECTED_SPEC_VERSION` /
  `EXPECTED_TRANSACTION_VERSION`, #276 -- a runtime upgrade that reorders them fails check 0,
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
  non-zero marker read this way counts as confirmed. The submit response — p2p gossip acknowledgement
  or the operator node's JSON-RPC reply — is never the evidence. (This rule is unchanged by the
  §2.1a submission-path correction: whatever channel carried the transaction, the proof is always a
  re-read from verified finalized state.)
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
  testnet peers anyway (OQ5, resolved that way); a provider wanting the operator-node source runs
  their own node where the Agent runs.
- **Never a third party's RPC.** No configuration path points the Agent at a Control-Plane- or
  Portal-run RPC endpoint — ADR-044 §1's prohibition, enforced by the fencing above and by the
  docs. The Control Plane remains reachable only on the mTLS gRPC push path (ADR-027, unchanged).
- **Runtime drift as eclipse-adjacent failure:** a node (or light-client peer set) serving a
  different `spec_version` fails check 0 (§3.2) — the Agent refuses rather than acting on state it
  cannot interpret (ADR-044 §1's runtime-compatibility rule, required test 8).
- **Transport crypto is ADR-048-compliant by construction (default path).** smoldot-light's native
  `DefaultPlatform` only dials TCP/WebSocket with Noise (X25519 key exchange, Ed25519
  signatures); its multi-stream WebRTC support is a `future::Pending` stub
  (`smoldot-light-0.17.2/src/platform/default.rs:119`, `connect_multistream` at `:297`), so no
  WebRTC/QUIC path exists to be non-compliant — and ADR-048 §3 (`docs/adr/048-no-nist-p256.md`,
  merged as `302bb02`/#241) already refuses `/quic-v1` and `/webrtc-direct` multiaddrs in listen,
  public and boot-node addresses, naming ADR-044's embedded light client as unaffected (TCP or
  WebSocket with Noise). **Required test (slice 1):** a chain spec whose boot-node list carries a
  `/webrtc-direct` or `/quic-v1` multiaddr is ignored or refused at config load — the Agent never
  dials a non-ADR-048 transport.
- **Operator-node TLS uses ADR-048 §2's configuration, never library defaults.** When
  `source = operator_node` runs over `wss://` or HTTPS JSON-RPC, the Agent builds an explicit
  rustls `CryptoProvider` with key-exchange groups limited to `X25519MLKEM768` (where the provider
  offers it) and `X25519`, and `supported_verify_schemes` returning `ED25519` only (ADR-048 §2's
  Rust rule). This is the same configuration the Control Plane's side takes from the shared
  `internal/pki` helper (`CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}` —
  ADR-048 §2's Go rule; note the helper and the Agent dev-certificate Ed25519 migration are
  ADR-048 implementation obligations still pending on `main`: `control-plane/internal/pki/tls.go`
  does not carry `CurvePreferences` yet, and `deployments/scripts/generate-dev-certs.sh:102,139,143,151`
  still generate RSA-3072). Slice 1 implements ADR-048 §2's Rust configuration directly rather
  than accepting rustls defaults, so the Agent is compliant from its first release.

---

## 7. Implementation plan (reviewed slices)

### 7.1 Stack dependencies (merge order — hard)

The slices below touch **only** `provider-agent/`, `tests/`, `docs/`, `deployments/`. They depend
on this chain (the task's "1a→1b→A1→#238"); as of `df3a64c` two of the four are merged:

1. **Slice 1a** — `feat/onchain-scheduling-slice-1a-resource-market`: zone/VM capability on-chain
   + capacity ledger. **Merged** (`df3a64c`, #218).
2. **Slice 1b** — `feat/onchain-scheduling-slice-1b-pallet-scheduling` (branch, **not merged**):
   `pallet-scheduling` + runtime wiring — provides `ScheduledLeases`, `DeployConfirmations`,
   `LeaseCreator` bridge.
3. **A1** — `feat/scheduling-confirm-deployed-by-provider` (branch, **not merged**, stacked on
   1b): the `confirm_deployed_by_provider` extrinsic (§1.2) — the write Phase A submits.
4. **#238** — `feat/deploy-request-verification-fields`: `DeployRequest.workload_definition`
   (10) + `scheduling_block_hash` (11) + the provider-agent exhaustive adaptation (`fdb2c0a`).
   **Merged** (`960f64f`).

So the remaining hard prerequisite is **1b → A1 merging** (the checks read `pallet-scheduling`
storage and the submitter calls the A1 extrinsic; neither exists on `main` yet). Phase A slices
stack on `main` + 1b + A1; none of them modifies `protocol/` or `blockchain/` — if a slice
discovers it needs a protocol/runtime change, that is a stop-and-rescope signal, not a silent
expansion.

### 7.2 Slice 1 — chain access layer (`agent-chain` crate)

**Status: MERGED** (#273, `f296c56`). Its gated testnet integration test ran live (RAW-genesis sync
mode — the node-side checkpoint gap is residual #274); the wasmtime build-weight measurement and the
cross-language codec vectors are in the PR record.

**Files (new/changed):** `provider-agent/crates/agent-chain/` (whole crate: `verifier.rs`,
`codec.rs`, `source_light.rs`, `source_operator.rs`, `lib.rs`, `Cargo.toml`);
`provider-agent/crates/agent-core/src/lib.rs` (`ChainSettings` + defaults);
`provider-agent/Cargo.toml` (workspace member); `provider-agent/Cargo.lock` (smoldot-light +
transitives — the only lockfile churn in the plan); `provider-agent/crates/agent-cli/src/main.rs`
(config load + verifier construction, still unused by `deploy` — `chain_mode` stays `off`).

**Contents:** the `ChainVerifier` trait and both transports; SCALE codec + storage keys + golden
vectors cross-checked against the Go bridge's encoders (`registrar.go:583-620`); spec-version
exact-match gate; lag gate; chain-spec loading and genesis-hash binding; tokio bridge for
smoldot-light (pinned as an unmodified crates.io dependency per the ADR-044 licence amendment, J11);
operator-node endpoint fencing (loopback/socket only) and its ADR-048 §2 TLS configuration
(explicit rustls `CryptoProvider`: X25519MLKEM768/X25519 key exchange, `ED25519`-only verify
schemes — never rustls defaults, §6).

**Tests (slice 1):** codec golden vectors (incl. cross-language vector from the Go bridge's
`signCall` output shape); storage-key derivation vectors; `Lease`/`SchedulingRecord`/
`DeployConfirmations` decode (incl. malformed-input refusals); spec-version mismatch refusal; lag
gate refusal/lift; operator-node fencing refusal; a chain spec whose boot-node list carries a
`/webrtc-direct` or `/quic-v1` multiaddr is ignored or refused at config load (ADR-048 §3's
required test, §6); smoldot-light integration test against the local
testnet: warp-sync from boot peers and read a finalized `Leases` entry, and a peer serving an
invalid justification is rejected (ADR-044's required test 1); wasmtime build-weight measurement
recorded in the PR.

**Boundary:** no `deploy` behaviour changes; `chain_mode = off` remains the only mode, so merging
this slice changes nothing observable.

### 7.3 Slice 2 — the four checks + confirmation flow

**Status: MERGED** (#277, `8f31cca`; +29 tests, baseline 250 → 279 passed / 2 ignored). Its E2E
half — the live-chain landing of required test 3 and the literal kill of required test 7 — rides
with slice 3 (§7.4); the slice's own residuals are listed in its PR body and carried in the Status
paragraph above.

**Files:** `provider-agent/crates/agent-api/src/lib.rs` (inject `chain: Arc<dyn ChainVerifier>`
into `AgentGrpcServer` `:206-218`; run check 0 + checks 1–4 in `deploy` between `:447` and
`:461`; refusal contract §3.4; enqueue confirmation on success);
`provider-agent/crates/agent-chain/src/submit.rs` (single-flight queue, nonce, submission through
the configured source's channel — **no separate RPC client on the default path**: smoldot-light's
transactions service gossips the transaction over p2p (§2.1a); `operator_node` keeps JSON-RPC
`author_submitExtrinsic` to its own node; finality wait, restart-rescan entry point);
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

**Status: MERGED** (#278, `7f54d53`). Beyond the file list below, the slice adds: `deployments/scripts/export-agent-chain-spec.sh`
gained a `--chain` flag (the dev stack's Agent must verify `openinfra-dev` — the chain the Compose
control-plane writes its leases to — not only the standalone `openinfra-local` testnet);
`deployments/scripts/enable-agent-chain-verify.sh` (the opt-in wrapper: peer-id discovery from the
node's logs, spec export, config flip — the frozen container entrypoint cannot carry it); and
`tests/e2e/tools/chainverify/` (a test-only Go helper: the forged `DeployRequest` push no Control
Plane path produces, and the chain-side `DeployConfirmations` read the suite's rows are asserted
against). The dev-stack compose wiring is the `./local/chain` read-only mount on the agent service
(inert until the opt-in runs); the suite's restart row kills the disposable Agent literally (SIGKILL
on the confirmation-enqueued anchor) and asserts the marker 0-at-kill / non-zero-after-restart /
exactly-one-landing, chain-read. `push+pull deployed once` stays Phase B and the suite reports it as
such, row by row (ADR-043 §2).

**Files:** `deployments/local/agent/` entrypoint + compose wiring (chain-spec volume,
`chain_mode: verify` opt-in for the dev stack — the dev stack uses the `light_client` source
against the testnet peers per the OQ5 resolution; no separate submit endpoint);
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
  revisit is deliberate. **Flagged for Phase B (owner review):** the `Created → Active` transition
  is today made by the Control Plane bridge (`EnsureLeaseActive`, `worker.go:308`) — a Control
  Plane authority ADR-043 removes in the end state. Phase B (pull dispatch) cannot rely on it:
  either the lease is `Active` at creation, or activation becomes a provider/consumer-signed
  transition; otherwise the pull path waits on a lease that never activates, or on a CP authority
  that no longer exists. Phase B's design must settle this before it ships.
- **J4 — Confirmation submission is asynchronous** (queue + restart rescan), not blocking the gRPC
  response: the push path's latency/success semantics stay exactly today's (ADR-044 §3 "keeps
  reporting as today"), and a slow finality never converts a successful deploy into a failure.
- **J5 — No new sled fields.** The chain's `DeployConfirmations` is the source of truth for
  confirmation state; the restart rescan derives everything from existing `WorkloadRecord`s. Less
  state, less drift; the cost is one finalized read per running record at restart (bounded by
  `max_workloads`).
- **J6 — `scheduling_block_hash` is audit-correlation only in Phase A** (logged, length-checked),
  per PR #238's own field doc. Not a refusal criterion — OQ4 resolved: audit-only in Phase A
  (PR #243 review).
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
- **J11 — smoldot-light's GPL-3.0 + Classpath-exception licence: resolved, with obligations.** The
  owner accepted it explicitly (« Yes, accept GPL+CE », in-session 2026-12-08), recorded as an
  ADR-044 Status-section licence amendment (merged `b7f8dbc`/#245) — see OQ1's resolution below.
  Slice 1 must honour the amendment's obligations: smoldot stays an **unmodified crates.io
  dependency** pinned in `Cargo.lock`; the Classpath exception keeps the Agent's own code under its
  own licence when linked; any distributed Agent binary/image ships the GPL-3.0 text with the
  exception, names the exact smoldot/smoldot-light versions, and makes their Corresponding Source
  available (GPL-3.0 §6); modifying smoldot or adding any other GPL dependency needs a new owner
  decision. (Had it been rejected, the fallback would have been a (b)-only Phase A with the AC
  residual named (§2.1b) — there is no permissive pure-Rust GRANDPA-verifying light client to swap
  in.)

### Open questions — status (updated per the owner review of PR #243)

- **OQ1 — Licence: RESOLVED (owner).** The owner accepted
  `GPL-3.0-or-later WITH Classpath-exception-2.0` (smoldot/smoldot-light) inside `provider-agent`
  (« Yes, accept GPL+CE », in-session 2026-12-08), recorded as an ADR-044 Status-section licence
  amendment, merged as `b7f8dbc` (#245). Obligations (unmodified pinned crates.io dependency;
  distributed binaries ship the licence text, exact versions and Corresponding Source; modifying
  smoldot or adding another GPL dependency needs a new owner decision) are listed in J11. Slice
  1's light-client half is unblocked.
- **OQ2 — Metadata-codegen deviation: ACCEPTABLE (reviewer, PR #243).** Hand-rolled SCALE +
  exact-match version gate (J2) is consistent with ADR-044 §1's intent and with the Go bridge's
  precedent. No ADR erratum required.
- **OQ3 — AC #1 vs the dual-source plan: YES, AS WRITTEN (reviewer, PR #243).** The default
  `smoldot-light` transport satisfies the first acceptance criterion; `operator_node` is the
  ADR-044 §1-permitted fenced secondary, and its fencing (loopback/local socket, ADR-048 §2 TLS)
  keeps the "never a third party's RPC" property.
- **OQ4 — `scheduling_block_hash` depth: AUDIT-ONLY in Phase A (reviewer, PR #243).** J6 stands;
  no provenance verification of the referenced block in Phase A.
- **OQ5 — Dev-stack topology: light client in the dev stack, literal loopback fencing (reviewer,
  PR #243).** The Compose stack uses the `light_client` source (peers = testnet nodes via the
  chain spec); `operator_node` keeps its loopback/local-socket fencing unchanged.
- **OQ6 — Runtime follow-up (not Phase A; note added per owner review):** `confirm_deployed_by_provider`
  currently does not check the lease's state/`end` (A1 `:750-770`) — confirming an expired lease
  still writes the marker. Harmless for Phase A (the marker records "was deployed"; the Agent only
  submits for Active leases it runs), but a runtime follow-up issue should decide whether the
  extrinsic should refuse terminal leases. **ADR-047 angle (owner review):** ADR-047 §4's
  `settle_provider_reward(lease_id)` requires a deploy confirmation as an eligibility input
  (`DeployConfirmations`, `docs/adr/047-validator-driven-challenges-and-derived-rewards.md` §4,
  merged `ca3e57d`/#239) — and since ADR-044 that confirmation is **signed by the provider
  itself**, so the confirmation alone does not prove that anything ran; the reward derivation must
  account for that, which makes this OQ6 hardening (refusing terminal/expired confirmations) an
  input to ADR-047 as well. The reviewer handles the ADR-047 side; nothing changes in Phase A.
  Filed separately; no Phase A slice depends on it.
- **OQ7 — Fees sequencing: Phase A does not wait for #230 (reviewer, PR #243).** ADR-046 is now
  Accepted and merged (`5a96c44`/#236), but the runtime still has no `pallet-transaction-payment`
  (`blockchain/runtime/src/lib.rs:67`); Phase A ships feeless, and #230's implementation gates
  only public-network *pull* (ADR-044 §7).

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
sections, esp. §1–§8 + threat model + tests, **and its Status-section licence amendment**, merged
`b7f8dbc`/#245), `docs/adr/043-control-plane-optional-end-state.md` (§1–§3 + §7–§8),
`docs/adr/045-tenant-identity-and-spec-delivery.md` §2 (`openinfra-spec-v2`),
`docs/adr/047-validator-driven-challenges-and-derived-rewards.md` §4 + Amendment 1,
`docs/adr/048-no-nist-p256.md` §2–§3, issue #228 via `gh issue view` (all seven acceptance
criteria), and the PR #243 owner review via `gh pr view 243 --json comments` (the correction, the
licence settlement, and the merge-hold note).

Checked against source — first draft at `main` `3039cc5`; corrections re-verified against `main` at
`df3a64c` (which merged #218, #238, ADR-046 #236, ADR-047 #239+#246, ADR-048 #241, the licence
amendment #245) unless noted:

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
- `protocol/proto/openinfra/agent/v1/agent.proto:82-187` (DeployRequest fields 1–11 on `main` after
  the #238 merge `960f64f`: `security_context = 9` at `:160`, `workload_definition = 10` at
  `:174`, `scheduling_block_hash = 11` at `:186`, with the "fail closed when empty" / "audit
  correlation, not Agent-verified" doc comments);
  `protocol/proto/openinfra/shared/v1/shared.proto:107-147` (WorkloadDefinition, requirements,
  constraints).
- Branch `origin/feat/scheduling-confirm-deployed-by-provider` (= A1, head `7e4ba04`, **not
  merged**):
  `blockchain/pallets/scheduling/src/lib.rs:176-179,330-337,396-398,436-438,515-517,600-655,
  706-717,750-770` (BoundedRequirements, SchedulingRecord, ScheduledLeases, DeployConfirmations,
  NotTheScheduledProvider, schedule_workload commit path, root confirm_deployed,
  confirm_deployed_by_provider). Branch `origin/feat/onchain-scheduling-slice-1b-pallet-scheduling`
  (head `129dfe8`, **not merged**): same pallet + `control-plane/internal/orchestrator/worker.go:303`
  (EnsureLeaseActive on the on-chain path). Slice 1a is merged on `main` (`df3a64c`/#218):
  `blockchain/pallets/resource-market/` exists, `blockchain/pallets/scheduling/` does not.
- External (cargo registry cache, versions as cached; **re-verified for the correction**):
  `smoldot-0.19.4` (`src/json_rpc/methods.rs:404-405` — `author_submitAndWatchExtrinsic` /
  `author_submitExtrinsic`; `:510,513` — `transaction_v1_broadcast` /
  `transactionWatch_v1_submitAndWatch`; `:408-456` — the read-method table; `src/executor/vm.rs`
  wasmtime gating; edition 2024),
  `smoldot-light-0.17.2` (`src/json_rpc_service/background.rs:860` — `author_submitExtrinsic`
  handler calling `transactions_service.submit_transaction`; `:888` — `author_submitAndWatchExtrinsic`;
  `:2609` — `transaction_v1_broadcast`/`transactionWatch_v1_submitAndWatch`;
  `src/transactions_service.rs:111,215` — the service gossips transactions to the light client's
  p2p peers; `src/platform/default.rs:119,297` — multi-stream WebRTC is a `future::Pending` stub;
  Cargo.toml: GPL-3.0-with-Classpath-exception, features, `Client::add_chain`/`json_rpc_request`
  API, examples/basic.rs),
  `wasmtime-36.x` (already in repo via `blockchain`, PR #207).
- `deployments/local/blockchain-testnet/docker-compose.yml:27-90` (alice/bob/charlie topology,
  bootnodes, RPC ports); `deployments/provider-agent.md` (agent container posture);
  `blockchain/node/src/chain_spec.rs:16-46` (dev/local chain specs);
  `tests/e2e/suites/` (00,10,20,30,40,50 + `lib/common.sh`, `run.sh`);
  `docs/adr/045-tenant-identity-and-spec-delivery.md:83-93` (`openinfra-spec-v2` salted
  commitment — versioned into §3.3 check 2 per the owner review);
  `docs/adr/046-transaction-fees-and-anti-spam.md` (merged `5a96c44`/#236; §2 duty table naming
  `confirm_deployed_by_provider`, §5 first-confirmation refund);
  `docs/adr/047-validator-driven-challenges-and-derived-rewards.md` §4 (`settle_provider_reward`
  requires a `DeployConfirmations` input; merged `ca3e57d`/#239, Amendment 1 `99a75e3`/#246);
  `docs/adr/048-no-nist-p256.md:77-92` (§2 TLS: Go `internal/pki` `CurvePreferences` helper, Rust
  explicit `CryptoProvider` X25519MLKEM768/X25519 + `ED25519`-only verify schemes, dev-certificate
  Ed25519 migration) and `:94-104` (§3 chain-node networking: TCP/WebSocket+Noise only,
  `/quic-v1` and `/webrtc-direct` refused; ADR-044's light client unaffected — merged
  `302bb02`/#241);
  `blockchain/runtime/src/lib.rs:67` (no `pallet-transaction-payment` on `main` today);
  `control-plane/internal/pki/` (no `CurvePreferences` yet — grep-verified: ADR-048 §2's helper is
  an unimplemented obligation); `deployments/scripts/generate-dev-certs.sh:102,139,143,151` (still
  RSA-3072 — the ADR-048 §2 Ed25519 migration is pending);
  ADR-044 Status-section licence amendment (merged `b7f8dbc`/#245: « Yes, accept GPL+CE »;
  obligations as listed in J11).

Not re-verified here (taken from the ADRs' own Verification sections, which were checked against
source at their acceptance): ADR-038 §2/§6 internals; ADR-028 §2/§3 text.
