# ADR-047: Validator-driven challenges and derived rewards

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« OK for ADR-047 »* —
after reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted
as written, which settles all three Open questions in its direction: one round of grace for evidence
(§1); `parent_hash` seeding first, with VRF or commit-reveal as the named follow-up (§2); no Reward
Points for leases not scheduled on-chain (§4). Nothing here is implemented by this document; issue
#231 carries the implementation, and #240 carries §1 ahead of the rest.

This is the ADR that ADR-043 §5 names as the Stage 1 gate **"Validator-driven challenges and derived
rewards"** (kill-test row K6). ADR-043 preferred settling it as an amendment to ADR-041; ADR-041 is
still Proposed in another contributor's PR (#219), so this gate is a separate document. **If ADR-041
is accepted, its §2 rows for `RewardOrigin` and `ChallengeOrigin` ("Kept") are superseded by this
ADR.**

**Numbering note.** `047` follows ADR-046 (PR #236) in submission order.

## Context

### What is already decentralized, read from source

More of this gate exists than the issue assumed:

- **Validator rounds are permissionless and bonded.** `submit_evidence` is `ensure_signed`, requires
  an active validator, forbids self-scoring, and requires the validator to be assigned to the
  `(provider, round)` committee (`blockchain/pallets/network-validator/src/lib.rs:696-720`).
  `close_round` is callable by any active validator once `MinQuorum` submissions exist (`:776-800`).
- **Reputation is written on-chain at round close.** `close_round` aggregates and writes dimension
  scores through `T::ReputationUpdater::record_dimension_score` (`:798-830`).
- **Validator rewards are derived on-chain.** The runtime credits validator Reward Points through
  `ValidatorRewardsBridge::accrue` → `pallet-rewards::accrue_points`
  (`blockchain/runtime/src/lib.rs:525-535`), with no root call.
- **Providers already sign their own liveness and challenge answers.** `submit_heartbeat` and
  `submit_response` are `ensure_signed` by the provider (`blockchain/pallets/availability/src/
  lib.rs:237-238,298-303`).

### What is still centralized

- **`issue_challenge` is root-only, and the root picks the answer.** `issue_challenge(origin,
  provider, expected_response, lifetime)` requires `ChallengeOrigin = EnsureRoot`
  (`availability/src/lib.rs:251-257`; `runtime/src/lib.rs:467`). The caller supplies
  `expected_response`, so whoever issues a challenge also decides what counts as passing it.
  **No Go code calls it**: no `blockchainbridge` call index targets it. It is a pre-ADR-011 path that
  ADR-011's validator rounds replaced in practice.
- **Provider rewards take their inputs from the root.** `pallet-rewards::calculate_reward(origin,
  lease_id, provider, resource_units, duration, reputation, availability_percent)` requires
  `RewardOrigin = EnsureRoot` (`rewards/src/lib.rs:93-104`; `runtime/src/lib.rs:458`). The formula
  is on-chain, but **every input is asserted by the caller**, including the provider's reputation and
  availability, which the chain already stores. **No Go code calls it either**: the bridge only reads
  reward balances (`blockchainbridge/rewards.go:26,40`). Provider Reward Points therefore do not flow
  today at all.

### A gap found while writing this ADR: rounds are not bound to time

`submit_evidence` accepts **any** `round: u64`. Its checks are assignment, bounds, duplicates and
copied evidence (`network-validator/src/lib.rs:720-760`); nothing ties `round` to the current block.
The mapping `round = finalized_block / RoundLength` exists only in the Go daemon
(`control-plane/internal/networkvalidator/round.go:44`, `DefaultRoundLengthBlocks = 100`).

The committee is a pure function of `(provider, round, nth)` (`committee`, `:988-1005`), so any
party can compute it for every round number. A cartel of `MinQuorum` validators colluding with a
provider can **search round numbers until all of them are assigned to that provider**, then submit
and close a round with whatever scores they like. Bonds and disputes (ADR-018) still apply, but the
committee-assignment defence of ADR-011 §1 (*"Slots are assigned, not self-selected"*) is bypassed.
This is a defect in shipped code, filed as #240 so it can be fixed before this ADR is
implemented.

## Decision

### 1. Rounds are defined by the runtime, not by the daemon

- The runtime gains a constant `RoundLength` (blocks; starting at the daemon's 100) and a function
  `current_round() = block_number / RoundLength`.
- `submit_evidence` rejects any `round` other than the current round or the immediately previous one
  (a one-round grace for evidence gathered at a boundary). `close_round` accepts only rounds that
  have ended and are within a bounded closing window.
- The Go daemon reads `RoundLength` from runtime metadata instead of its own default, so the two can
  never disagree.

This closes the round-grinding gap on its own and should ship first, independently of the rest of
this ADR.

### 2. Committees become unpredictable until their round starts

Binding rounds to time stops grinding, but committees for future rounds are still computable today,
which leaves a window to bribe or coordinate in advance.

- At the first block of each round, `on_initialize` stores `RoundSeed[round] = parent_hash`: one
  bounded write per round, pruned after the closing window.
- The committee seed becomes `blake2_256((provider, round, nth, RoundSeed[round]))`. The rest of
  `committee()` is unchanged.

**Residual, stated honestly.** The Aura block author of a round's first block can influence
`parent_hash` slightly, by choosing which extrinsics to include. This requires collusion between a
Chain Authority and the validators who benefit. Removing that bias needs a VRF (BABE) or a validator
commit-reveal scheme, which is a follow-up, not this ADR.

### 3. Remove root-issued challenges

`pallet-availability::issue_challenge` and `ChallengeOrigin` are **removed**. Validator rounds
(ADR-011) are the challenge mechanism: validators challenge providers directly (`SolveChallenge`,
`MeasureBandwidth` on the Agent) and submit attributable, bonded evidence. The provider-signed
`submit_response` path, which only answers root-issued challenges, is removed with it. No caller
exists in the codebase, so nothing breaks. The storage migration clears `Challenges` and
`PendingChallenges`.

### 4. Provider rewards derived from chain state, claimed permissionlessly

`calculate_reward` is replaced by **`settle_provider_reward(lease_id)`**: `ensure_signed`, callable
by anyone (normally the provider), once per lease (`ProcessedLeases` already enforces this). Every
input is read from finalized state instead of being passed in:

| Input | Source |
|---|---|
| provider | `pallet-lease::Leases[lease_id].provider` |
| eligibility | lease in a terminal state; a deploy confirmation exists (`DeployConfirmations`, ADR-044) |
| resource units | `pallet-scheduling::ScheduledLeases[lease_id]` committed `cpu`/`ram`/`storage`, combined by a fixed integer formula defined at implementation |
| duration | from the deploy-confirmation block to the block the lease became terminal (the lease records that block; a small storage addition) |
| reputation | `pallet-reputation`'s stored score for the provider at settlement |
| availability | the provider's availability dimension score from validator rounds (bps converted to percent) |

The existing arithmetic in `calculate_reward` (checked multiplication, integer division, the
`ZeroReward` guard) is kept. Only where its inputs come from changes.

**Scope.** Only leases scheduled on-chain (ADR-038) carry their resource commitment on-chain, so only
they are settled this way. Leases created through the custodial bridge path have no on-chain resource
record. They are not rewarded in Reward Points until they move to on-chain scheduling, which is
consistent with ADR-043's direction. `RewardOrigin` is then removed.

### 5. Liveness and heartbeats

The Control Plane's Redis heartbeat stops being an input to anything on-chain. Liveness is what the
availability dimension of validator rounds measures. The provider-signed on-chain `submit_heartbeat`
stays as a cheap signal validators may use; ADR-046 §2 already refunds one heartbeat per interval.

### 6. Degraded quorum

Below `MinQuorum` active validators, rounds cannot close, so reputation and availability stop
updating and provider rewards settle on stale scores. This must be visible: the dashboard (and any
Portal) reports "validator quorum degraded" with the active count. Nothing falls back to a root
path.

### 7. Rollout and rollback (ADR-012 §7)

1. **Round binding (§1).** Ships first, as a fix. Daemons read `RoundLength` from metadata.
2. **Round seeds (§2).** Additive; committees change only for rounds that start after the upgrade.
3. **Remove `issue_challenge` (§3).** No callers; storage migration clears its maps.
4. **`settle_provider_reward` (§4)** ships alongside the root-gated `calculate_reward` for one release;
   then `calculate_reward` and `RewardOrigin` are removed.

**Rollback**: steps 1–2 revert by runtime upgrade with no state loss beyond `RoundSeed`; step 3 is not
reverted (no users); step 4's root path stays available for one release.

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| Round grinding by a validator cartel | Fabricated reputation for a colluding provider | §1: only the current round is accepted |
| Committees known in advance | Bribery or coordination before the round | §2: seed unknown until the round starts |
| Block author biases `parent_hash` | Slightly steerable committees | Needs author–validator collusion; VRF or commit-reveal is the named follow-up |
| Root sets challenge answers or reward inputs | Arbitrary pass/fail, arbitrary rewards | §3 and §4 remove both root paths |
| Reward claimed twice | Double reward | `ProcessedLeases`, unchanged |
| Reward for a lease never deployed | Unearned reward | Requires a deploy confirmation (ADR-044) and a terminal lease |
| Quorum below `MinQuorum` | Scores freeze | Reported as degraded (§6), never silently replaced by a root path |

## Tests required

1. Evidence for a future round, or for a round older than the grace, is rejected; evidence for the
   current round is accepted.
2. A simulated cartel searching round numbers can no longer get a round assigned to all its members
   outside the current round.
3. Committees for round r differ when `RoundSeed[r]` differs, and cannot be computed before round r
   starts; `RoundSeed` is pruned after the closing window.
4. The daemon and the runtime agree on `round` at every boundary block.
5. `issue_challenge` no longer exists; the migration empties `Challenges` and `PendingChallenges`.
6. `settle_provider_reward` pays the same points as `calculate_reward` given the same inputs, reads
   every input from storage, refuses a non-terminal or unconfirmed lease, and refuses a second call.
7. A custodial lease without an on-chain resource record is refused with a specific error.
8. Below `MinQuorum`, the degraded state is reported and no root path is used.

## Out of scope

- VRF or commit-reveal randomness (named follow-up to §2's residual).
- Changing the reward formula itself, or the reward-to-balance economics (ADR-011 §5, ADR-029).
- Validator slashing and disputes (ADR-018, unchanged).
- The governance origins of ADR-041, apart from superseding its `RewardOrigin`/`ChallengeOrigin` rows.

## Consequences

- After step 4, no reward or challenge path depends on the Control Plane or the root key: kill-test row
  K6 becomes passable.
- `pallet-availability` loses `issue_challenge`, `submit_response`, and their storage.
- `pallet-rewards` gains `settle_provider_reward` and later loses `calculate_reward` and
  `RewardOrigin`.
- `pallet-network-validator` gains runtime-defined rounds and per-round seeds.
- `pallet-lease` records the block a lease became terminal.
- The Go validator daemon reads `RoundLength` from metadata.
- If ADR-041 is accepted, its §2 table loses two "Kept" rows.

## Open questions for the accepting reviewer

1. **One round of grace** (§1) for evidence at a boundary: enough, or too much?
2. **`parent_hash` seeding** (§2) as a first step, with VRF or commit-reveal later: acceptable?
3. **No Reward Points for custodial leases** (§4): acceptable, as an incentive to move to on-chain
   scheduling?

## Verification

Checked against source: `blockchain/pallets/network-validator/src/lib.rs:485-500,549-800,988-1010`;
`blockchain/pallets/availability/src/lib.rs:102-105,237-303,334-344`;
`blockchain/pallets/rewards/src/lib.rs:93-150,182`; `blockchain/runtime/src/lib.rs:458,467,525-535`;
`control-plane/internal/networkvalidator/round.go:11-44`; `control-plane/internal/blockchainbridge/`
(call-index constants and `rewards.go:26,40`; no caller of `issue_challenge` or `calculate_reward`).
Read: ADR-043 §5, ADR-046 §2, ADR-041 §2 (PR #219 branch).
