# ADR-072: Autoscaler for replica groups: tenant-held policy, signed intents, spending cap

## Status

Proposed. Not accepted. Refs #348 (ADR-056 Phase 3a), #343 (tenant observation, ADR-053), #146 (real metrics), #62 (failover, separate). This is the new ADR that ADR-056 §4 requires before any autoscaling code. It changes no code and lifts no `AGENTS.md` prohibition by itself.

**Numbering note.** `068` is storage (#453), `069` is the gateway ADR, `070` and `071` are on open branches. This file takes `072`.

**Gates.** Implementation waits for: ADR-038 Amendment 1 accepted (accepted 2026-12-21) and its runtime code landed; ADR-056 Phase 1 landed; ADR-053 (tenant observation) accepted, because scaling needs signed metrics; and the runtime-orchestration gate that ADR-038 lifts only for #50 and reselection, which this ADR names as its own gate (ADR-012 §6). Scaling up without signed metrics is not allowed under any reading of this ADR.

## Context

ADR-056 §2 gives the decisions to three parties: the tenant signs a policy, the tenant's own client evaluates it and emits a signed **scale intent**, and the chain creates or stops replicas. The Control Plane has no role. ADR-056 Q1 decided the policy is a fixed rule set at first. Open questions left to this ADR: which signals, how much they can be trusted, and the spending cap.

Today the inputs do not exist. Agent usage counters are zero stubs (`agent-api/src/lib.rs:167`), `StreamMetrics` is unimplemented (#146), and heartbeats are not readable by a tenant. So the first thing this ADR does is say what it will not scale on.

## Decision

### 1. Who decides

- **Policy.** Tenant-signed, part of the group's signed spec revision (ADR-056 §1): `min`, `max`, the rule set below, cooldown, hysteresis, and `spend_cap`. A new revision is needed to change any of them.
- **Evaluation.** A pure function of (policy, signed observations in the window, current desired count). Any party with the same inputs computes the same intent. The tenant's client runs it; a Portal may run it as a convenience (ADR-043), but the protocol never needs one.
- **Intent.** The tenant signs `{group_commitment, desired, sequence, deadline}` (ADR-012 §4). The chain accepts it only if the sequence is higher than the last applied, and the deadline has not passed. A repeated or stale intent is a no-op.
- **Action.** Increase: `schedule_replica_group` for the missing replica indices (ADR-038 Amendment 1). Decrease: the tenant's signed stop for the highest indices. The chain never stops a replica without a signed intent.

The Control Plane never evaluates a rule, never signs an intent and never decides a placement.

### 2. Rule set (fixed, first version)

- Two signals: CPU utilisation and memory utilisation, each the mean across live replicas in the window. Request rate is a later signal, added after gateway observations exist (ADR-069 G1).
- Scale up when the signal stays above the high threshold for the whole window. Scale down when it stays below the low threshold for the whole window. Between them, nothing changes (hysteresis).
- Cooldown: after any applied intent, no new intent for `cooldown_blocks`.
- The step is one replica per intent. A larger move takes several intents, each with its own sequence.
- The thresholds, window and cooldown are tenant-chosen in the signed spec, with protocol bounds: window at least N blocks, cooldown at least M blocks. The values of N and M are product choices (open question 2).

A fixed rule set is simple to audit. A tenant's own code is out of scope until a later ADR.

### 3. Which metrics the chain can trust

- A signal is valid only if it is an **observation signed by an independent observer** (ADR-053 / #343). A Provider Agent's own report is input only and never sufficient alone (ADR-056 §3).
- Observations are from at least **two independent observers** per replica. The window value is the median. A replica with fewer than two observers contributes nothing to the decision, and the intent is refused for the window rather than guessed.
- Signed with the composite Ed25519 + ML-DSA-65 scheme where the observer key is long-lived (ADR-050 §1).
- Window values are bounded: a missing window is not treated as zero. A scale decision on missing data is refused and reported as an explicit error, never as a silent hold (ADR-056 Tests 5 pattern).

Until ADR-053 and real metrics (#146) exist, the autoscaler has no valid input. That is a deliberate block, not an omission.

### 4. Spending cap

- `spend_cap` in the signed policy: the maximum replica-hours, and the maximum total escrow the group may draw in a period, plus the absolute `max` replicas (ADR-056 §1).
- The chain checks the cap **at scheduling**, against the escrow balance and the period's running total (ADR-029 escrow, ADR-030 pricing). A scale-up above the cap is refused on-chain, so a stolen policy key cannot exceed it even if the key signs valid intents.
- Scale-down never breaks the cap.
- The cap is a per-tenant and per-group limit. A global replica cap is a separate protocol bound (ADR-056 open question 5).

### 5. Key compromise and rotation

- A stolen policy key can sign intents within the cap, which is the bound on its damage. The tenant rotates the key (ADR-050 §3 path), and a revoked key's intents are refused on the next finalized read (ADR-067 §4).

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Fake load, from a provider | Scale-up for cost | Two independent observers, median, signed (§3) |
| Missing or delayed metrics read as zero | Wrong scale-down | Missing window refused, never zero (§3) |
| Intent replay | Repeated scale | Sequence and deadline (§1) |
| Flapping | Churn | Hysteresis and cooldown (§2) |
| Stolen policy key | Cost exhaustion | Cap checked on-chain (§4) and rotation (§5) |
| Control Plane forges a decision | Authority | No Control-Plane path exists (§1) |

## Tests required (for the implementing PRs)

1. A signed intent above the current count creates replicas through the chain path. A scale above `max` is refused.
2. A scale-down stops only the replicas the tenant signed for. No stop without a signed intent.
3. A replayed or stale-sequence intent is a no-op.
4. Load oscillating inside the hysteresis band produces no intents beyond the cooldown rule.
5. A window with fewer than two observers per replica refuses the decision with an explicit error.
6. A scale-up above `spend_cap` is refused on-chain; the cap holds with a valid key.
7. Decision is reproducible: the same policy and observations give the same intent on two independent evaluators.
8. The Control Plane process is absent: scale decisions complete (K9 reconstruction).

## Out of scope

- Replica placement and anti-affinity (ADR-038 Amendment 1).
- Automatic replacement of a dead replica (ADR-056 Phase 3b, #62 follow-up).
- Pricing and billing details (ADR-029, ADR-030, ADR-059).
- Request-rate and latency signals (after ADR-069 G1).
- A tenant's own scaling code.

## Open questions for the accepting reviewer

1. **Thresholds and default values**: product choice. Propose defaults only after real metrics exist.
2. **Window, cooldown bounds**: the protocol minimums (N and M blocks).
3. **Observer count**: two independent observers, or three for a stronger median?
4. **Spending cap unit**: replica-hours or escrowed tokens? Recommendation: both, the stricter applies.
5. **Gate order**: confirm that no scale-up runs before ADR-053 is accepted, even on a test network.
