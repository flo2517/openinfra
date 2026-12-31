# ADR-028: Provider Agent disconnected mode and durable command reconciliation

## Status

Accepted (by the repository owner, explicitly, relayed in-session — after reviewing a full summary
of this ADR's decisions and their reasoning, then confirming to proceed with implementation).

Originally written by Claude Code, autonomously, in response to issue #16, and held as Proposed per
the convention established by ADR-016/018/025/026/029: it decides what an autonomous Provider Agent
is and is not allowed to do when it cannot reach the Control Plane — a real security/liveness
boundary, not a narrower technical decision. Nothing here is implemented yet by this ADR itself;
issue #16 is unblocked by this acceptance and now carries the implementation work.

**No prior spec exists.** `docs/` was searched for an existing "disconnected mode" design before
writing this — none exists, despite issue #16's phrasing ("the specified... mode"). This ADR *is*
the spec, not a write-up of one that already existed.

## Context

**What already exists and this ADR builds on, verified against source, not assumed:**

- **Local durable workload state already exists and already survives restart.**
  `agent-core::local_state::LocalState` (`provider-agent/crates/agent-core/src/local_state.rs`) is
  a `sled`-backed store keyed by `workload_id`, holding `WorkloadRecord { workload_id, lease_id,
  image, spec_hash, container_id, phase, egress_mbps, rate_limited }`. `reserve_workload` is
  already idempotent by design: a retried request for the same `workload_id` with the same
  `spec_hash` returns `Reservation::Existing` rather than erroring or double-provisioning; a
  different `spec_hash` under the same `workload_id` is rejected as `WorkloadConflict`. This is
  most of "persist bounded workload state and last acknowledged command locally" already built —
  this ADR's job is to close the specific gaps below, not to invent the mechanism from nothing.
- **Restart recovery already exists.** `agent-executor`'s `recover()` (`provider-agent/crates/
  agent-executor/src/lib.rs:435`) runs at Agent startup, reads every persisted `WorkloadRecord`, and
  reconciles it against what Docker actually reports (`engine.inspect`): a container still running
  is re-marked `Running` (and has its `tc` rate limit reapplied if it was lost, ADR-025 §3); a
  container the Agent can no longer find is marked `Lost`, an explicit terminal-but-honest phase —
  never silently dropped, never reported as if it were still fine. This is the existing answer to
  issue #16's "restart" test case at the container level; this ADR extends it to cover the
  Control-Plane-relationship state that sits alongside it (last acknowledged command, lease
  expiry), which `recover()` does not currently touch.
- **Capacity is already bounded by an operator-configured cap.** `ExecutorSettings::max_workloads`
  defaults to 8 (`agent-core/src/lib.rs`) and `reserve_workload` enforces it by counting records
  whose `phase.consumes_capacity()` before accepting a new one. Durable workload state is therefore
  already disk-bounded in proportion to this existing, already-enforced cap — a handful of small
  `WorkloadRecord`s, not an unbounded log.
- **Commands are unary and Control-Plane-initiated, not Agent-pulled from a queue.**
  `ProviderAgentService.Deploy`/`Stop` (`protocol/proto/openinfra/agent/v1/agent.proto`) are called
  *by* the Control Plane *into* the Agent's own gRPC server (`agentmanager.Client.DeployAndConfirm`,
  `control-plane/internal/agentmanager/client.go`). There is no Agent-side inbound message queue to
  bound — a genuinely partitioned Agent simply never receives a call at all; the connection attempt
  itself fails on the Control Plane's side. What needs bounding is not a receive queue but the
  Agent's own durable record of *what it has already done*, so a redelivered command after a
  partition heals is handled idempotently rather than reapplied.
- **The Agent's heartbeat loop and its own gRPC server already share one process and one
  `LocalState` handle.** `agent-cli/src/main.rs`'s `handle_start` spawns the background heartbeat
  task and builds the `ProviderAgentServiceServer` in the same `tokio` runtime, both holding
  `Arc<LocalState>`. This ADR's "reject new work while disconnected" mechanism can therefore be
  simple in-process shared state — no cross-process coordination needed, confirmed by reading
  `handle_start` directly rather than assumed.
- **Nothing today lets the Agent know when a lease actually ends.** `DeployRequest` (`agent.proto`)
  carries only `workload_id`, `lease_id`, `image`, and `ResourceLimits` — no expiry timestamp,
  despite `shared.proto`'s `Lease` message already having `start`/`end` fields that are simply never
  sent to the Agent. This is a real, concrete gap this ADR must close, not a detail to gloss over:
  "continue existing workloads according to an explicit lease policy while disconnected" is
  impossible for the Agent to do correctly without knowing, locally, when its own lease ends.
- **The Control Plane already refuses to dispatch to a stale-heartbeat provider.**
  `agentmanager.AgentManager.Deploy` (`control-plane/internal/agentmanager/manager.go`) already
  checks `conn.Status != ACTIVE || time.Since(conn.LastSeen) > heartbeatTimeout` before calling
  through. Heartbeat cadence is 15s, Redis-side TTL is 45s (`providerjoin.defaultHeartbeatInterval`/
  `defaultHeartbeatTTL`). Both numbers are reused below rather than inventing new ones.
- **A directly comparable retry/backoff precedent already exists and is already accepted.**
  `providerjoin.Reconciler` (`control-plane/internal/providerjoin/reconciler.go`) already retries
  failed chain registrations with exponential backoff (base 5s, doubling, capped at 10 minutes,
  terminal after 10 attempts). This ADR reuses the same backoff shape for the Agent's own
  reconnection attempts, rather than choosing new numbers with no precedent.

**Checked against `AGENTS.md`/ADR-012 §6 before designing anything, the same discipline ADR-018 used
for its own gate check:**

- **"Runtime orchestration" (`AGENTS.md`, gated by ADR-019, unblocks #50/#62) does not apply.**
  ADR-019's gate is about scheduling/placement logic evaluated somewhere new — deciding *where* or
  *what* to run. Nothing in this ADR gives the Agent a new placement decision to make: it continues
  running exactly the containers the Control Plane already told it to run, under the exact lease
  terms already communicated, and it accepts no new work while disconnected. "Keep doing what you
  were already authorized to do, and refuse anything new until reconnected" is the deliberate
  opposite of autonomous orchestration, not a smaller version of it. No gate needs lifting.
- **"Direct Agent-to-chain access" (gated by ADR-020, unblocks #53–#56) does not apply.** The Agent
  never talks to the chain today, connected or disconnected, and nothing in this ADR changes that —
  disconnection from the *Control Plane* is not proximity to the chain. This ADR does not propose
  any chain-facing capability, bounded or otherwise.
- **No other §6 gate reads on this topic.** Checked line by line: ADR-017 (multi-Control-Plane),
  ADR-021 (content-addressed storage), ADR-022 (TEE), ADR-023 (governance), ADR-024 (replicated
  off-chain data plane) — none apply. This is Stage 0 resilience hardening (milestone v1.0, per the
  issue's own tag), matching ADR-012 §5's description of what v1.0 is for: hardening Stage 0, not
  decentralizing past it.

## Decision

### 1. Detecting disconnection

The Agent declares itself **disconnected** after **3 consecutive failed heartbeat attempts**
(~45s at the existing 15s cadence) — chosen specifically to match the Control Plane's own existing
staleness window (`defaultHeartbeatTTL` = 45s = 3× `defaultHeartbeatInterval`), so both sides agree
on the same boundary rather than each independently guessing when the other has given up. A single
transient failure does not trip disconnected mode — matches the same tolerance-for-noise reasoning
`AllowlistClientCertVerifier`/heartbeat-freshness code elsewhere in this codebase already applies
before treating something as truly gone. "Failed" includes any error from the heartbeat call: a
network error, an unreachable Control Plane, an expired mTLS certificate (ADR-027 composes here
directly — an unrenewed expired leaf certificate is one concrete way into this exact state), or a
non-2xx gRPC status.

Reconnection is retried indefinitely at the reused `Reconciler` backoff shape — base 5s doubling to
a 10-minute cap — never permanently giving up, because the Agent has no other job once disconnected
besides trying to stop being disconnected and honoring the lease-expiry policy below. This is
distinct from ADR-027's own retry loop for certificate *renewal specifically*, which does stop once
the certificate expires; the two loops interact (an expired cert makes every reconnection attempt
fail until renewal or manual intervention succeeds) but are not the same loop.

### 2. What the Agent does and does not do while disconnected

*Amended by ADR-044 §5 (accepted): a chain-lag readiness gate is added in both of ADR-044's
phases — the Agent refuses new work while its finalized chain view lags beyond `MaxFinalityLag` —
and, in ADR-044's pull mode only, losing the Control Plane no longer blocks new work on the pull
path. `stop` stays exempt in every mode. The rules below are unchanged for the push path.*

- **Continues running already-deployed workloads, unmodified.** Docker containers do not require a
  live Control Plane connection to keep running, and nothing in this ADR adds a mechanism that
  could stop them beyond the lease-expiry enforcement in §3. No code path introduced here can pause,
  restart, or otherwise disturb a healthy running container just because heartbeats are failing.
- **Refuses new work.** `Deploy` on the Agent's own gRPC server consults an in-process
  "disconnected since" marker (set by the same background task that owns the heartbeat loop,
  read by the request handler — both already share `Arc<LocalState>` and run in one process, so no
  new IPC is needed) and returns `FAILED_PRECONDITION` with an explicit "agent is disconnected from
  the Control Plane, refusing new work" message the moment 3 consecutive heartbeat failures have
  been recorded — never a silent timeout, never a fabricated success. This is deliberately a
  one-way gate for *new* commitments only.
- **`Stop` is always accepted, regardless of connection state.** There is never a safety reason to
  refuse "stop this workload" — refusing it would make disconnection strictly more dangerous, not
  less. This asymmetry matters specifically for the case where the partition is one-directional
  (the Agent cannot reach the Control Plane outbound, e.g. asymmetric routing/DNS, but the Control
  Plane can still open an inbound connection to the Agent's server) — winding down is always safe,
  taking on new commitments is not.
- **Never fabricates Control Plane acknowledgement.** `agent-core::local_state::WorkloadPhase`
  (`Provisioning`/`Starting`/`Running`/`Stopping`/`Stopped`/`Failed`/`Lost`) is already, entirely, a
  vocabulary of *locally observed* truth — it contains no phase that claims Control-Plane-side
  confirmation, and this ADR does not add one. This invariant is stated explicitly here as
  something every future change must preserve: nothing this ADR introduces may synthesize a value
  that presents an unconfirmed action as Control-Plane-confirmed (e.g., no locally-invented
  "lease renewed" or "deployment acknowledged" state that wasn't actually returned by the Control
  Plane). `DeployResponse.success` continues to mean exactly what it means today — the Agent's own
  local confirmation that the container is actually running — and disconnection changes nothing
  about that meaning; disconnection only ever produces the explicit refusal above, never an
  optimistic guess.

### 3. Lease policy: local, deterministic, bounded by the lease's own term — not by an arbitrary timeout

**The gap this closes:** `DeployRequest` today carries no lease expiry, so the Agent has no way to
know, locally, when it must stop a workload on its own. This ADR adds `lease_end`
(`google.protobuf.Timestamp`) to `DeployRequest`, sourced from the `Lease.end` the orchestrator
already holds in Postgres before it ever calls `Deploy`
(`control-plane/internal/orchestrator/worker.go`) but today never forwards. `WorkloadRecord` gains
a matching persisted `lease_end` field (`#[serde(default)]`, matching the existing backward-compat
convention `egress_mbps`/`rate_limited` already use, so records written before this field existed
still deserialize).

**The policy itself, deliberately simple:** a background task (reusing the existing 15s heartbeat
cadence — no new timer, no new polling loop) compares each active `WorkloadRecord.lease_end`
against the Agent's local clock, with the same **2-minute clock-skew tolerance** already established
elsewhere in this codebase (`providerjoin.maxHeartbeatClockSkew`) rather than inventing a new
number. Once `lease_end` plus tolerance has passed, the Agent calls its own existing `stop()` path
— the same code `StopRequest` already drives — with no dependency on the Control Plane being
reachable. This runs **unconditionally**, connected or not: while connected, the Control Plane
normally sends an explicit `StopRequest` at lease end anyway, so local enforcement rarely fires
first; while disconnected, it is the only thing that fires, and having it always-on rather than
disconnection-conditional avoids a second code path that only gets exercised in the rare case,
which is exactly the kind of under-tested branch this repository's "no silent mocks, no placeholder
success paths" working method (`AGENTS.md`) warns against.

**No separate global "how long can the Agent stay disconnected" timeout is introduced.** The
authorized operating window is already exactly the union of its currently-held leases' own terms —
adding a second, arbitrary bound on top would either be redundant (shorter than the shortest lease,
achieving nothing) or wrong (longer than some lease, contradicting the lease's own authorization).
Once every currently-held lease has locally expired, the Agent has nothing left it is authorized to
run; it keeps retrying reconnection (§1) indefinitely, at the capped backoff, with zero running
workloads, until it reconnects or is restarted.

### 4. Reconciliation on reconnect: status-first, by construction, not as a separate protocol step

**Design choice: every heartbeat carries a full workload-state snapshot, not just the first one
after a reconnect.** `HeartbeatSigningPayload` (`control_plane.proto`) gains a bounded repeated
field, `WorkloadStatusSummary { workload_id, phase, container_id, spec_hash }`, one entry per
locally-known workload (bounded by the same `max_workloads` cap as `LocalState` itself — 8 by
default, operator-configurable, never unbounded). This is deliberately **not** a special "resuming
after disconnect" message with its own detection logic and its own bug surface; it is simply what
every heartbeat already contains, always, at negligible marginal cost given the existing cap. The
reconnect case is then not a special protocol step at all — it is just "the first heartbeat that
succeeds after some failed ones," carrying exactly the same payload shape as every other heartbeat,
which is precisely what "status-first" as stated in the issue's acceptance criteria means in
practice: the Agent's actual observed state rides on the very call that re-establishes contact, not
a step that happens after new commands might already have been dispatched.

**Reconciliation is synchronous inside `ReportHeartbeat`, not a separate async pass.** The Control
Plane's existing `ReportHeartbeat` handler (`providerjoin.Service.ReportHeartbeat`) is extended to
diff each reported `WorkloadStatusSummary` against its own `workloads` table row and correct drift
using the **existing** workload state machine (`WORKLOAD_STATE_*` in `control_plane.proto`) — e.g.
Control Plane believed `DEPLOYING`, Agent reports `Running` → advance to `RUNNING`; Control Plane
believed `RUNNING`, Agent reports `Lost`/`Failed` → mark `FAILED` and let the **existing**
orchestrator retry/failure-reporting path take over; Control Plane believed `FAILED` on such a report
alone, Agent reports `Running` → back to `RUNNING` (added 2026-12-24), at the earliest three minutes
after the failure, only while the lease is `Active` in finalized storage, and never once a stop was
requested or the lease given back. With an overlay it goes back to `DEPLOYING`, so that the
orchestrator attaches it first (ADR-010). No new orchestration logic is introduced here
— this reuses the state machine and transition logic that already exists for every other state
change; it is only newly *fed* by the Agent's own report instead of solely by the orchestrator's own
actions. Because this reconciliation completes before `ReportHeartbeat` returns its response, and
`internal/orchestrator`'s dispatch path only ever acts on the Postgres state that reconciliation
just updated, "the Control Plane never dispatches a new command against stale state" holds by
construction, not by a race-prone ordering convention layered on top.

**Idempotency for redelivered commands:**

- **`Deploy` is already idempotent** via `reserve_workload`'s existing `spec_hash` comparison
  (`Reservation::Existing` for a retried identical request, `WorkloadConflict` for a genuinely
  different one under the same `workload_id`) — no change needed, confirmed by reading
  `local_state.rs` directly.
- **`Stop` gains the same property explicitly.** A `Stop` call for a `workload_id` that is already
  `Stopped`, `Failed`, or unknown to `LocalState` returns success (not an error) — stopping
  something that is already stopped, or that never existed from this Agent's point of view, is not
  a failure condition. This closes the "duplicate command" test case the issue names for the `Stop`
  side, which today has no explicit idempotency contract stated anywhere.
- **`StopKeepingData` stops a workload for good and keeps its container and volumes** (added
  2026-12-24). They go with a later `Stop` or at the lease's end. The Control Plane sends it when it
  gives up on a deployment nobody asked to stop. It is a separate RPC because an Agent ignores a field
  it does not know, and would run a plain `Stop`, which deletes the data. An Agent that does not know
  the RPC refuses the call and changes nothing. While an earlier stop has not finished, the answer is a
  failure, so the Control Plane asks again; `STOPPED` is attested only by the call that stopped it.
  The Agent records the workload id before it answers, known or not, and refuses every later deployment
  of it, including one that was still waiting.
- **A `Lost` workload is looked at again** (added 2026-12-24), every 20 seconds for a container and 15
  for a VM, not only when the Agent starts. If it runs it is taken back as `recover()` does, if it is
  stopped it becomes `Failed`, and with no answer it stays `Lost`.
- **A tenant's stop of a failed workload deletes what was kept** (added 2026-12-24). The Control Plane
  records it and sends a plain `Stop` at each sweep until the Agent answers, also to an Agent that was
  away. `Stop` fails while the container or one of its volumes could not be removed, so that it is sent
  again. It also refuses every later deployment of that workload id, as `StopKeepingData` does.

### 5. Partition vs. genuine death: explicitly not distinguishable, and this ADR does not pretend otherwise

Neither side can tell, from a stopped heartbeat alone, whether the Agent process died, the host is
unreachable, or the network between them is partitioned in one or both directions. This is stated
plainly rather than papered over, the same honesty ADR-012 §2 already required of "operator-level
collusion" and "bootstrap centralization": *not solved here*. The concrete, deliberately narrow
consequence: the Control Plane's only defensive action against a provider that stays disconnected
indefinitely is what already exists — stop scheduling new work to it, per `agentmanager.Deploy`'s
existing staleness check — and let §3's lease-expiry policy eventually reclaim the workload's
resources on the Agent's own side, whether or not the Agent ever reconnects. **This ADR does
not add any Control-Plane-side mechanism to detect, reassign, or migrate a disconnected provider's
workloads to a different provider.** That is auto-healing/migration territory (#62), explicitly
gated behind ADR-019 (on-chain orchestration) per ADR-012 §6, and this ADR does not attempt to get
ahead of that gate. A tenant whose provider goes permanently dark is, today and after this ADR,
left with an eventually-expired lease and no automatic replacement — an honest, visible gap, not a
silently assumed-away one.

## Consequences

- Proto changes needing the standard `AGENTS.md` consumer analysis before implementation:
  `DeployRequest.lease_end`, and `HeartbeatSigningPayload.workload_status` (the new bounded
  `WorkloadStatusSummary` repeated field). Consumers: `agent-cli`/`agent-executor` (producer of the
  heartbeat field, consumer of `lease_end`), `internal/orchestrator` (must start populating
  `lease_end` from the `Lease` row it already reads before calling `Deploy`), `providerjoin.Service`
  (new reconciliation logic inside `ReportHeartbeat`), and `internal/protocolcontract` (new
  contract-conformance cases).
- `WorkloadRecord` gains a persisted `lease_end` field — a `local_state.rs` schema change,
  non-breaking via `#[serde(default)]`, matching the existing precedent from ADR-025 §3's
  `egress_mbps`/`rate_limited` additions.
- A new always-on background task in `agent-cli`'s long-running process (lease-expiry enforcement,
  §3) alongside the existing heartbeat-loop task — both already share `Arc<LocalState>`, so no new
  cross-task coordination primitive is needed beyond what `handle_start` already has.
- `agentmanager`/`agent-api`'s `Deploy` handler gains an explicit disconnected-mode refusal branch;
  `Stop` gains an explicit idempotency contract for already-stopped/unknown workloads.
- `providerjoin.Service.ReportHeartbeat` gains workload-state reconciliation logic reusing the
  existing `WORKLOAD_STATE_*` machine — new code, but not a new state machine.
- This ADR does not change `agentmanager.AgentManager`'s existing staleness-based dispatch refusal
  or `Directory.ListSchedulableProviders`'s heartbeat-freshness filter — both already do the right
  thing for a disconnected provider (stop scheduling to it) with no changes needed.
- Explicitly does not add: any new global disconnected-mode timeout, any Control-Plane-initiated
  workload migration/reassignment, any Agent-to-chain capability, or any queue of inbound commands
  on the Agent side (none is needed, per the Context section's "unary, not pulled" analysis).

## Open questions for the accepting reviewer

- **The 3-consecutive-failure / 45s disconnection threshold.** Chosen to match the Control Plane's
  existing heartbeat-staleness window exactly, which is a real, defensible reason, but it has not
  been tested against real-world transient-failure rates (e.g. a flaky link that fails every third
  heartbeat indefinitely without ever reaching a clean 3-in-a-row). Worth watching once implemented.
- **Whether `Stop`'s new idempotency contract needs a distinguishable response** (e.g., a
  `StopResponse` field saying "was already stopped" vs. "stopped just now") **for operator/audit
  visibility**, or whether "success either way" is sufficient. This ADR takes the simpler answer
  (success either way, no new field) but flags the alternative as reasonable and not strongly
  argued against.
- **Whether workload-status reconciliation belongs on every heartbeat forever, or should shrink to
  a delta-only format once this ships and proves the always-full-snapshot approach's bandwidth cost
  is negligible in practice** (it should be, at `max_workloads` ≤ a handful of entries by default,
  but this ADR does not measure it).

## Verification

Checked against source before writing: `provider-agent/crates/agent-core/src/local_state.rs` (full
file — `WorkloadRecord`, `WorkloadPhase`, `reserve_workload`'s idempotency/conflict/capacity logic);
`provider-agent/crates/agent-executor/src/lib.rs` (`recover()` at line 435, `WorkloadPhase::Lost`
assignment, the ADR-025 §3 rate-limit-reapplication comment); `provider-agent/crates/agent-core/
src/lib.rs` (`ExecutorSettings::max_workloads` default of 8); `provider-agent/crates/agent-cli/
src/main.rs` (`handle_start`'s background heartbeat task and `AgentGrpcServer` construction sharing
one process and one `Arc<LocalState>`); `protocol/proto/openinfra/agent/v1/agent.proto` (full file —
`ProviderAgentService`, `DeployRequest`/`StopRequest`, confirmed no lease-expiry field exists);
`protocol/proto/openinfra/shared/v1/shared.proto` (`Lease` message's `start`/`end` fields, confirmed
never forwarded to the Agent); `protocol/proto/openinfra/controlplane/v1/control_plane.proto` (full
file — `HeartbeatSigningPayload`, `WorkloadState` enum, `ReportHeartbeatRequest`/`Response`);
`control-plane/internal/providerjoin/service.go` (full file — `ReportHeartbeat`,
`defaultHeartbeatInterval`/`defaultHeartbeatTTL`/`maxHeartbeatClockSkew`);
`control-plane/internal/providerjoin/reconciler.go` (full file — the backoff-shape precedent
reused for reconnection retries); `control-plane/internal/agentmanager/manager.go` (full file —
`AgentManager.Deploy`'s existing staleness check, `heartbeatTimeout`); `control-plane/internal/
agentmanager/directory.go` (`ListSchedulableProviders`'s heartbeat-freshness filter);
`control-plane/internal/agentmanager/client.go` (`DeployAndConfirm`, confirming Deploy/Stop are
Control-Plane-initiated unary calls, not Agent-pulled); `control-plane/internal/orchestrator/
worker.go` (confirms the orchestrator already holds `Lease` rows, including `end`, before calling
`Deploy`, and never forwards them); `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`
(§2's honest-gap framing for operator collusion/bootstrap centralization, mirrored in this ADR's §5;
§5, §6 — confirmed no gate applies); `docs/adr/018-slashing-and-economic-penalties.md` (the gate-
check discipline this ADR's Context section mirrors); `docs/adr/025-bandwidth-usage-reporting-and-
rate-limit-enforcement.md` §2 (the `#[serde(default)]` backward-compat precedent reused for
`lease_end`); `AGENTS.md` (frozen-architecture, prohibited-changes, and working-method sections, in
full).

Refs #16. Related: ADR-012 §2/§6 (honest-gap framing, gate-check discipline), ADR-018 (gate-check
discipline precedent), ADR-025 §2/§3 (heartbeat-extension and `#[serde(default)]` precedents),
ADR-027 (mTLS PKI hardening — an unrenewed expired certificate is one path into the disconnected
state this ADR governs; the two proposals compose but are independently mergeable).

## Amendment 1 — the end of a lease is estimated again while the chain can be read (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical decisions)

Status: Accepted, decided by the coordinator under the repository owner's delegation for technical decisions, 2026-12-24. Changes §3 for a workload whose lease is on the chain. An Agent that cannot read the chain keeps §3 as it is.

Context. The end of a lease is a block. §3 stops the workload on the Agent's clock, at a time estimated once, when the workload starts, with 3 seconds for each remaining block, plus 2 minutes. When blocks come slower, that time comes before the end block, and the tenant loses the last part of its term. A test shows it: with blocks of 4 seconds, a lease of 1200 blocks is stopped at block 930. On a lease of 90 days, blocks 1% slower than planned cost about 21 hours.

Decision.
1. **A new estimate every minute.** For each workload that is not over, the Agent reads the finalized head, the chain's own time at that head (`Timestamp::Now`) and the lease. When the lease names this provider and is Active or Disputed, the end is estimated again: that time plus 3 seconds for each block left. This applies to containers and VMs, in `chain_mode` verify and pull. ADR-044 §2 already lists the lease; `Timestamp::Now` is the value the Agent already reads when it starts a delivered workload, and this amendment also allows it here.
2. **Only later, never earlier.** An estimate earlier than the stored one is ignored. The chain takes at most one block in each slot of 3 seconds, so the end block cannot come earlier than estimated by more than one slot, and an earlier estimate comes from an old reading. The tenant has read a notice that names the end block, and no move brings the stop forward.
3. **A chain that answers but stands still.** An estimate depends on the finalized head alone, not on when it is read. A head that does not move gives the same time again, so nothing is extended: the workload stops 2 minutes after the last estimate, as when the chain cannot be read. If the head moves again before that, so does the estimate.
4. **A limit in every case.** The end is never moved further than one planned term after the first estimate (the lease's blocks at 3 seconds each). A workload therefore runs at most about twice its planned term plus the 2 minutes, whatever the chain or the node that answers says. Blocks more than twice as slow as planned, on average, still cost the tenant the last part. The Agent logs a warning then.
5. **Kept on disk.** The first estimate and the current one are stored with the workload, so a restart neither loses the move nor starts the limit again.

What the signed log says.
- The `LEASE_END` notice (ADR-039 Amendment 5) names the end block. An estimate that moves does not change that block, so no second notice is written.
- The `LEASE_ENDED` entry (ADR-039 Amendment 7) is now signed only when the container surely ran until the end block. (Amendment 2 replaces the comparison of times that follows.) The Agent keeps the time of the stop with its mark. At a finalized head past the end, the end block is at least 3 seconds old for each block since but one; when the stop is not after that moment, the entry is not written and the mark is dropped. So a container stopped too early (points 3 and 4, or a chain that could not be read) gets no `LEASE_ENDED`, and its log has no STOPPED entry. `observe` does not change: it never shows a verified end of term for such a stop, since there is no entry to verify.
- In doubt, nothing is signed. When the chain is read only long after the stop, and its blocks were slow in between, a stop that was on time can also stay without an entry.
- This binds an honest Agent. A provider that lies about its own stop is not caught by it: what a pass means stays as Amendment 7 says.

Who pays for the longer time.
- **The tenant, at the same prices, and never more than its escrow holds.** The Agent measures the workload until it stops, and its statements carry that use as before. The chain bounds what it bills by the lease's limits over the chain seconds since funding, up to the end block, not by the planned length of the term. So the time that slow blocks add before the end block is billed like the rest, and use after the end block is not.
- **An escrow sized for the planned time runs out before the end block.** `max_charge` is fixed when the escrow is funded, and the chain has no call that adds to it. With blocks of 4 seconds, the use a term can bill is a third more than planned. The rule for an exhausted escrow then applies as it stands: a notice, the provider's wait (`chain.exhausted_stop_secs`), and the stop. Nobody pays for that wait, as today.
- **The provider bears the longer time where nothing pays it today:** a lease with no escrow, or a wait set to `0`. Point 4 limits it to one more planned term.
- This amendment changes no price, no limit and no rule on the chain.

Limits.
- A chain that stands still, or cannot be read, for long enough near the end of a lease still ends the workload before its end block. This is §3's choice: with no chain, the clock decides.
- The Control Plane's overlay network ends at its own estimate, made at deployment. It is not changed here.
- A delivered function (ADR-061) ends at its first estimate. It is not changed here.
- The end moves for the data that a failed or disputed workload keeps, too: it is kept until the lease's end.
- A workload that started before the upgrade is estimated again like any other. An older Agent ignores the first estimate and keeps the current one.

Cost. Each minute, one read of the lease, one of the time and one of the head for each workload, and one flushed write when the end moves.

Tests.
- Agent, on a virtual clock with a term of 1200 blocks: blocks of 3 seconds stop it as before; blocks of 4 seconds stop it after its end block; an unreadable chain, a Created lease and another provider's lease keep the first estimate; a chain that stands still at block 600 stops it 2 minutes after the last estimate; blocks of 9 seconds stop it at the limit; blocks of 2 seconds never stop it earlier.
- Agent, stored state: never earlier, never past the limit, also after a restart, and not undone by an older copy of the record.
- Agent, signed entry: written for a stop after the end block; not written for one before it, nor in doubt.

## Amendment 2 — the end of a term is signed only when the chain had shown it before the stop (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical decisions)

Status: Accepted, decided by the coordinator under the repository owner's delegation for technical decisions, 2026-12-24. Changes one condition of Amendment 1 ("What the signed log says") and nothing that stops a workload.

Context. The stop at the end of a term follows the Agent's clock (§3). Amendment 1 signs `LEASE_ENDED` when the time of the stop, on that clock, is past the time of the end block, on the chain's. A clock that runs ahead by more than the 2 minutes of tolerance stops the workload early and gives the stop a late time, both by the same amount, so the comparison cannot see it.

Decision.
1. **No clock decides the signature.** Each minute, the Agent notes on disk each lease whose end is at or before the finalized head it read. The pull watcher notes the same for a lease that reads Expired. A stop at the end of the term is marked for the signed entry only when that note was there before the stop. The Agent's clock, the chain's time and the time of the stop no longer count.
2. **A normal stop always has the note.** The stop comes 2 minutes after the estimated end and the chain is read every minute.
3. **A stop without the note writes nothing**, and the Agent logs a warning that says so. This happens when the chain cannot be read around the end of the lease, when the clock is ahead, and at the limit of Amendment 1 point 4.
4. **A restart changes nothing.** The note is on disk, so an Agent restarted between seeing the end and stopping the workload still marks the stop.
5. **The reader blames nobody for a missing entry, and clears nobody.** For a lease whose term is over and whose log has no stop entry, `observe` says `not known` and keeps `not verified` as its verdict. A file whose last entries were removed reads the same, so the reader says to ask for the log from another copy. This proves no fault of the provider or of the tenant, rules none out, and does not say when the workload stopped. That includes a lease completed after its end block, which was refused before as a cut log. A lease completed at or before its end block with no stop entry is still refused.
6. **The chain's time and head are read once for each look**, then each lease. A slow node with many workloads then delays the last estimate less.

What stays. A clock that runs ahead still stops the workload early: §3 lets the clock decide, with 2 minutes of tolerance, so that an Agent with no chain stops on time. The tenant is not billed for time that did not run, and the log claims nothing. The Control Plane already refuses heartbeats from a clock more than 2 minutes off.

Tests.
- Agent, on the virtual clock of Amendment 1: a clock one hour ahead stops the workload at block 40 of 1200 and marks nothing; stops after the end block are marked; an unreadable chain, a chain that stands still and the limit mark nothing.
- Agent, stored state: no mark without the note, nor with the note of another lease or workload; the note survives a restart between the end and the stop.
- Reader: active and expired leases past their end, and a lease completed after it, read `not known`; a lease completed before its end is refused; a lease still running reads as before. A log cut before its signed STOPPED entry reads `not known` too.

## Amendment 3 — the end of a term is compared with the chain's time while the chain moves (Accepted)

Status: Accepted, decided by the coordinator under the repository owner's delegation for technical decisions, 2026-12-31. Nothing is implemented by this amendment; its code is a separate change. It changes the clock rule of §3, and the sentence on the clock under "What stays" in Amendment 2, only while the finalized head moves. Nothing else in Amendment 2 changes.

Context. The stop at the end of a lease follows the Agent's clock, with 2 minutes of tolerance (§3, and "What stays" in Amendment 2). A clock ahead by more than the tolerance stops the workload before its term is over on the chain's time. A clock behind stops it late. The chain's clock is the one the tenant pays by. A named volume or a database is kept for 7 days on the chain's clock after its lease ends. A VM's disk and a container's own layer are removed with the stop, so an early stop by the host's clock removes data while the tenant's term still runs.

Proposed decision.
1. While the finalized head has moved within the last 2 minutes, measured on a monotonic clock and not on the wall clock, the stop at a lease's end is decided by the chain's time at that head, not by the host's clock.
2. A head that stands still, or that cannot be read, leaves §3 as it is.
3. Amendment 1's limit on the estimate stays as it is.

What stays. The host-clock rule of §3 remains the fallback, and the Control Plane's refusal of heartbeats from a clock more than 2 minutes off is unchanged.

Consequences. An Agent with a readable, moving chain stops on the chain's time. When the chain's finality stalls, the host-clock rule applies, so a stalled chain has the same behaviour as today. Named volumes and databases are unaffected by the choice, because their retention runs on the chain's clock already. The VM disk and container layer case is the reason for this amendment, and it is still open for the reviewer to weigh.

Tests, if accepted.
- Agent, virtual clock with a moving head: a host clock ahead by more than the tolerance (10 minutes, for example) does not stop the workload before the end block, by the chain's time.
- Agent, virtual clock with a moving head: a host clock behind does not keep the workload running after the end block, by the chain's time.
- Agent, a head that stands still for longer than 2 minutes: the host-clock rule applies, as in §3.
- Agent, a chain that cannot be read: the host-clock rule applies.
- Agent, a monotonic measure: a wall-clock jump while the head moves does not change which rule applies.
