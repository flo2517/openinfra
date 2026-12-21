# ADR-066: On-demand invocation orchestration gate (ADR-019 scope for serverless functions)

## Status

Accepted by the repository owner, 2026-12-21, via the project's decision card. Refs #352 (serverless functions), #255 (section P4).

This ADR is the gate that ADR-061 §1 requires before any serverless runtime code lands. It is a
design document only. It authorizes no code, no runtime behaviour and no feature flag change.
Acceptance does not authorize invocation code by itself: ADR-061 Stage 2 still needs the prerequisites in §4.

**Numbering note.** `065` is claimed by the open pull request for the P2P mesh (ADR-065, PR #447).
This file takes `066` because no open pull request or `main` file claims it. If ADR-065 is renumbered
or this one is submitted earlier, the accepting reviewer renumbers under ADR-012's submission order.

## Context

`AGENTS.md` prohibits runtime orchestration until the ADR-019 gate is accepted for the scope in
question. ADR-038 accepted that gate for two scopes only:

- starting a workload because a lease was scheduled on chain (issue #50, `pallet-scheduling`);
- the provider-reselection slice of issue #62.

Both are triggered by a lease. A serverless invocation is a different trigger: the Agent starts a
fresh container because a caller sent an encrypted request, while the function's lease already
exists and stays unchanged (ADR-061 §2). ADR-038 does not cover that trigger, so it needs its own
accepted scope before any code starts a container on invocation.

The current code (checked on `main`) has no path that starts a container without a Control Plane
`DeployRequest` (`protocol/proto/openinfra/agent/v1/agent.proto`, `ProviderAgentService.Deploy`).
Pull dispatch of leases from finalized chain state is specified by ADR-044 §4 (Phase B) and is the
prerequisite that lets the Agent learn a function's lease with no Control Plane push.

## Decision

### 1. Scope of the gate

The on-demand orchestration scope is accepted only for this narrow case:

- an Agent that holds an **active** lease for a function (read from finalized chain state, ADR-044 §2)
  starts that function's container when a **valid, decrypted, authenticated** invocation arrives;
- the container is created from the lease's image digest (ADR-061 §3) and removed when the invocation
  ends or its timeout expires (ADR-061 §7);
- no other trigger is in scope: no event-driven start from another tenant's action, no scheduled start,
  and no start that a Control Plane or gateway requests (ADR-061 §5).

Starting a workload for any other reason still needs its own ADR under ADR-019.

### 2. Invariants the gate must keep

- **Control Plane independence.** With the Control Plane process stopped, an invocation is accepted
  and answered (ADR-061 T1). The Control Plane is not in the start path.
- **No authority over content.** The Agent starts only what the lease's committed digest names. An
  invocation cannot change the image, the limits or the lease (ADR-061 §3, §4).
- **Bounded capacity.** Every on-demand container takes a `reserve_workload` slot (`agent-core`
  `max_workloads`). When no slot is free the invocation is refused, not queued without bound
  (ADR-061 Q5).
- **Idempotency.** An invocation nonce is started at most once. A replay is refused (ADR-061 §4, T6).
- **Confirmation before success.** The caller gets a success result only after the container has
  started and the output is encrypted back to the caller. No `RUNNING` state is reported on chain
  because of an invocation (`AGENTS.md`, "never report RUNNING before authoritative confirmation").
- **No chain payload.** Only the commitments named in ADR-061 §4 and §6 cross to chain. Invocation
  bodies, outputs, timings and per-invocation logs stay off chain (`AGENTS.md` permanent rules).

### 3. Feature flag and default

The on-demand path sits behind an Agent-side setting, default **off**. With it off, a function's
lease is served only by the reserved-lease mode (ADR-061 Stage 1). Turning the flag on is a per-Agent
operator choice and is not a network-wide default. Rollback is turning the flag off; no state is kept
(ADR-061 §10).

### 4. Prerequisites that must be accepted or implemented first

Acceptance of this ADR does not unblock code by itself. Before any on-demand start is enabled:

1. **ADR-044 Phase B (pull dispatch)**: present on `main` (`chain_mode = pull` in
   `provider-agent/crates/agent-api/src/lib.rs`), and ADR-044 Amendment 2 (pull as the default) is
   accepted on `main` as of 2026-12-19. The end-to-end behaviour was not run for this document.
2. **Caller-to-Agent authentication** settled (ADR-061 §5 and Q9). **Not met.** The transport today is
   authenticated by a Control-Plane-operated CA (ADR-043 §3, ADR-027 §1). The open P2P mesh ADR-065
   (PR #447) covers peer-to-peer key exchange between workloads of one lease (`join_network`,
   `publish_mesh_key`). It does not decide how an outside caller authenticates to an Agent, so a
   separate ADR is still needed.
3. **Stage 1 measured.** The reserved-lease function path (ADR-061 Stage 1) must run end to end with the
   per-invocation measurement, so cold-start cost is known before the flag is ever turned on (ADR-061 T18).

### 5. What this ADR does not decide

- Warm instances and their lifetime (ADR-061 §9, Q7).
- Isolation beyond Docker (ADR-061 §8). Public multi-tenant use still needs the VM backend or a microVM ADR.
- Pricing (ADR-061 Q2 to Q4). Economic values stay with ADR-059.
- Failure detection, fencing and migration of an on-demand container. ADR-038 leaves that scope to
  #62's follow-up ADR; this ADR does not extend it.

## Tests required before the flag can be enabled

These extend ADR-061's test list for the on-demand path. None may be a mock of the path under test.

- **G1, Control Plane stopped.** With the Control Plane process down, a funded invocation starts a fresh
  container, returns an encrypted output, and leaves no state behind. The test fails if the Control
  Plane is running but the Agent still needs it.
- **G2, gate off.** With the flag off, an invocation for a function whose container is absent is refused
  with a clear error and starts nothing (ADR-061 T3).
- **G3, lease not active.** An invocation for a function whose lease is expired, abandoned or not
  confirmed on finalized chain state is refused before any container is created.
- **G4, capacity.** With all `max_workloads` slots taken, an invocation is refused and no container is
  created, and an existing workload keeps its slot.
- **G5, replay.** The same nonce presented twice starts one container and bills one invocation.
- **G6, no leftover container.** After timeout, crash or restart of the Agent, no container for an
  expired invocation remains running.

## Consequences

- **Positive.** The gate is written down before any code, so a reviewer can check a future PR against
  §1 and §2 rather than against intent. The Control Plane kill test is part of the gate text.
- **Negative.** The gate adds a second orchestration trigger to a model that has one today. It is more
  surface to review and to keep bounded.
- **Blocked.** ADR-061 Stages 1 to 3 stay blocked until this ADR is accepted and §4 is met. No runtime
  change is made by this document.

## Verification

- Checked on `main`: `docs/adr/038-on-chain-workload-orchestration.md` (scope and implementation status),
  `docs/adr/061-serverless-functions.md` (§§1, 2, 4, 5, 7, 10, Q5, Q9, tests T1, T3, T6, T18),
  `AGENTS.md` (prohibited changes, runtime orchestration row), `protocol/proto/openinfra/agent/v1/agent.proto`
  (`Deploy`).
- Open pull requests and remote branches checked for `066` and `065`: `065` is in PR #447, `066` is unclaimed.
- Pull dispatch checked by `git grep` on `origin/main` for `chain_mode` and ADR-044 Amendment 2. ADR-065 checked on its branch (`origin/claude/project-thread-7xfqfj`).
- Documentation only. No build or test was run because no code changed.
