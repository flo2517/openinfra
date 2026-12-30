# ADR-047: Validator-driven challenges and derived rewards

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« OK for ADR-047 »* —
after reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted
as written, which settles all three Open questions in its direction: one round of grace for evidence
(§1); `parent_hash` seeding first, with VRF or commit-reveal as the named follow-up (§2); no Reward
Points for leases not scheduled on-chain (§4). Nothing here is implemented by this document; issue
#231 carries the implementation, and #240 carries §1 ahead of the rest.

**Amendment 1 (Accepted, 2026-12-08).** A gap in §4's eligibility rule, found while reviewing the
#228 Phase A design, is closed by Amendment 1 below. The repository owner accepted it explicitly,
in-session on 2026-12-08: *« OK for the amendment »*. Its effects are folded into §4, the threat
model and the required tests.

**Amendment 2 (Accepted, 2026-12-10).** Four questions blocking §4's implementation (slice 3 of
#231, named in PR #321) are settled by Amendment 2 below. The repository owner chose explicitly,
in-session on 2026-12-10, one option for each question: *« Permissionless, no Agent »*, *« Add a
block field »*, *« Normal fee »* and *« Streaming only »*. They clarify §4 and Amendment 1 without
changing the eligibility rule.

**Amendment 3 (Accepted, 2026-12-21).** The owner chose that a round's committee is fixed at its
first block, that a dispute carries a bond, and that a validator's stake stays held while its round
can be challenged. See Amendment 3 below.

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
| eligibility | lease in a terminal state; a deploy confirmation exists (`DeployConfirmations`, ADR-044); **and Amendment 1's payment conditions hold**: a tenant-signed lease, an escrow paid by its consumer that settled in the provider's favour, and a closed dispute window |
| resource units | `pallet-scheduling::ScheduledLeases[lease_id]` committed `cpu`/`ram`/`storage`, combined by a fixed integer formula defined at implementation |
| duration | from the deploy-confirmation block to the block the lease became terminal (the lease records that block; a small storage addition), clipped to the escrow's `last_period_end` (Amendment 1) |
| reputation | `pallet-reputation`'s stored score for the provider at settlement |
| availability | the provider's availability dimension score from validator rounds (bps converted to percent) |

The existing arithmetic in `calculate_reward` (checked multiplication, integer division, the
`ZeroReward` guard) is kept. Only where its inputs come from changes.

**Scope.** Only leases scheduled on-chain (ADR-038) **by a tenant-signed `schedule_workload` (ADR-045; Amendment 1)** carry their resource commitment on-chain, so only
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
4. **`settle_provider_reward` (§4)** ships with Amendment 1's payment conditions from day one, alongside the root-gated `calculate_reward` for one release;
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
| Reward for a lease never deployed | Unearned reward | The deploy confirmation is provider-signed, so it is not enough alone. Amendment 1 also requires payment by a separate tenant and a closed dispute window |
| Self-dealing (provider acts as its own tenant) | Points bought with protocol and transaction fees | Named residual (Amendment 1). Cost vs. reward is tuned under ADR-029/030/#230; candidate fix: cap a lease's points by a multiple of the protocol fee it paid |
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
9. (Amendment 1) Each of these is refused:
   - a confirmed lease with no escrow;
   - a `Refunded` escrow;
   - settlement inside `DisputeWindow` (it succeeds after the window closes);
   - a disputed escrow, until it is resolved, after which it settles according to the outcome;
   - an escrow whose `payer` is not the consumer;
   - a lease with a custodial consumer.

   The rewarded duration is clipped to `last_period_end`.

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

## Amendment 1 — provider rewards follow the tenant's payment (Accepted, 2026-12-08)

### The gap

§4 makes a deploy confirmation (`DeployConfirmations[lease_id]`) the evidence that a lease ran.
Since ADR-044 §3, that confirmation is `confirm_deployed_by_provider`, **signed by the provider
itself**. A provider can therefore confirm a lease it never ran and claim
`settle_provider_reward`. The threat-model row "Reward for a lease never deployed" is mitigated
only by the provider's own word. The availability dimension of validator rounds does not close the
gap either, because it measures the provider in general, not one lease.

### The rule

A lease is eligible for `settle_provider_reward` only when **the tenant paid for it and did not
successfully contest it**. The rule reuses the escrow that ADR-029 already keys by `lease_id`
(`pallet-escrow::Escrows`, `payer`, the once-only `dispute_escrow`, `DisputeWindow`):

| Condition | Source |
|---|---|
| The lease's consumer signed it, not a custodial account | ADR-045's tenant-signed `schedule_workload`. Leases scheduled through the bridge's custodial account are not eligible (this extends §4's scope rule). |
| An escrow exists for the lease, and its `payer` is the lease's `consumer` | `pallet-escrow::Escrows[lease_id]` |
| The escrow settled in the provider's favour: `Completed`, or `Degraded` for a streaming escrow, and never `Refunded` | `EscrowState` |
| The dispute window has closed: `now > settled_at + DisputeWindow` | `pallet-escrow::DisputeWindow`, the same constant as ADR-029 §4.4 |
| If the escrow was disputed, the resolution paid the provider; settlement waits until it is resolved | `resolve_dispute` outcome |

The **duration** in the reward formula is capped by what was actually charged. For a streaming
escrow, the confirmed-to-terminal duration of §4 is clipped to the metered periods the escrow
settled: the end point is clipped to the escrow's `last_period_end`, a block number, and
`cumulative_charged` must be non-zero. A lease that was paid for only part of its life is rewarded
only for that part.

A consumer-signed `request_completion` (ADR-045) is **not required**. It ends the lease early, but
payment is the stronger signal of assent, and requiring both would let a tenant withhold rewards
for a lease it paid for in full.

### What this buys, and what it does not

- **Self-confirmation is no longer enough.** A reward needs a separate party, the tenant, to have
  paid and to have let the dispute window close.
- **The tenant cannot block a reward for free.** Disputing is once-only and goes to resolution. An
  undisputed, paid lease settles once the window closes without anything from the tenant.
- **Residual: self-dealing.** A provider acting as its own tenant pays itself through escrow. What
  that costs is ADR-030's protocol fee plus ADR-046's transaction fees, all burned or sent to the
  treasury. Whether that cost exceeds the Reward Points earned is an economic tuning question for
  ADR-029/030 and #230. This amendment names it and does not settle it. A natural follow-up is to cap
  a lease's points by a multiple of the protocol fee it paid.
- **Residual: `resolve_dispute` is still `DisputeOrigin = EnsureRoot`** (ADR-029 §4.5). Rewards on
  disputed leases therefore wait on root adjudication until ADR-041 or ADR-023 replaces that origin.
  Undisputed leases, the normal case, need no root action.

### Effect on the rest of this ADR (applied at acceptance)

- **§4.** The eligibility row reads "lease terminal, deploy confirmation exists, and Amendment 1's
  payment conditions hold". The scope paragraph narrows from "scheduled on-chain" to "scheduled
  on-chain by a tenant-signed lease".
- **Threat model.** "Reward for a lease never deployed" is mitigated by payment by a separate tenant
  plus a closed dispute window. "Self-dealing provider-as-tenant" is added as a named residual.
- **Tests required**, additions:
  1. A lease that is confirmed but has no escrow is refused.
  2. A `Refunded` escrow is refused.
  3. Settlement inside `DisputeWindow` is refused, and succeeds after it closes.
  4. A disputed escrow is refused until it is resolved, then settles according to the outcome.
  5. A lease whose escrow `payer` is not the consumer is refused.
  6. A custodial-consumer lease is refused.
  7. Duration is clipped to the charged periods.
- **Rollout (§7 step 4).** `settle_provider_reward` ships with these conditions from day one; no
  release accepts the weaker rule.
- **Dependency.** Provider Reward Points flow only once ADR-045's tenant-signed scheduling and
  ADR-029's escrow funding by the tenant exist. Today no provider Reward Points flow at all (see
  Context), so nothing is taken away.

## Amendment 2 — settling `settle_provider_reward`'s open points (Accepted, 2026-12-10)

Preparing slice 3 of #231 (§4 together with Amendment 1) surfaced four points the text left open
or got wrong against the code. Each was put to the owner as a choice between named options; the
owner's choice is quoted with each decision.

### 1. Caller: permissionless, and not the Agent (owner: *« Permissionless, no Agent »*)

`settle_provider_reward(lease_id)` stays exactly as §4 says: `ensure_signed`, callable by anyone,
once per lease. **The Provider Agent does not call it.** ADR-044 Amendment 1 rule 1 limits the
Agent's signed writes to `bond_stake`, and this amendment does not widen that set. In practice the
provider, an operator script, or any third party settles. That is safe because every input is
derived from finalized state and the reward always goes to the lease's provider, whoever submits.
Automatic settlement by the Agent is a possible later amendment to ADR-044, not a dependency of
slice 3.

### 2. Clip unit: escrow records a block number (owner: *« Add a block field »*)

Amendment 1 says the rewarded end point is "clipped to the escrow's `last_period_end`, a block
number". **The code disagrees.** `EscrowRecord::last_period_end` is a `u64` in **Unix seconds**
(`pallet-escrow`, #234), because the overlap check compares signed `MeteringSummary` endpoints,
which live in the signed time domain. §4's duration is counted in **blocks** (deploy-confirmation
block to terminal block), so comparing the two directly is a unit error.

Decision: `pallet-escrow` gains a block-number counterpart, written wherever `last_period_end` is
written today (`stream_settle` and `complete_and_payout`). It records the block at which the
escrow accepted its most recent charged period. `settle_provider_reward` clips the duration's end
point to that block. `last_period_end` keeps its seconds unit and its overlap-check role,
unchanged.

- **Why not reuse an existing field.**
  - `last_streamed_at` is only set by `stream_settle`; a final period charged through
    `complete_and_payout` would be missed.
  - `settled_at` is reset to the resolution block by every `resolve_dispute`.
- **Why not convert seconds to blocks.** The owner declined that option: dividing by a nominal
  block time drifts with real block production, and the clip would no longer be exact.
- **Known bound.** The acceptance block comes at or after the period's real end, by the metering
  submission delay. The clip can therefore credit at most that delay beyond the charged periods,
  never a period that was not charged.
- **Storage.** Adding the field changes the `EscrowRecord` layout. It ships with a versioned,
  panic-free migration (the #218 / #271 discipline). For existing entries, the new field is
  initialised from `settled_at` where the escrow is settled and never disputed, and left unset
  otherwise. An escrow without the field is not eligible until its next charge writes it.

### 3. Fees: a normal, paid call (owner: *« Normal fee »*)

`settle_provider_reward` pays the ordinary ADR-046 fee, which is burned, and is **not** a refunded
duty. ADR-046 §2 refunds obligations the protocol needs fulfilled, such as heartbeats and proofs.
Settling is a claim that benefits the caller's provider. A paid call also keeps a once-per-lease
but permissionless extrinsic from being a free spam surface.

### 4. Scope of "`cumulative_charged` must be non-zero" (owner: *« Streaming only »*)

The non-zero rule and the end-point clip apply **only to streaming escrows**, which is how
Amendment 1's paragraph ("For a streaming escrow, …") reads. A one-shot escrow that reached
`Completed` through `complete_and_payout` without streaming is already full payment for the
lease. Its `cumulative_charged` is not a reliable eligibility signal: `complete_and_payout` adds
the final `charged_amount` to it, so it is zero only when the lease completed at zero charge, and
for a one-shot escrow that says nothing about whether the provider was paid as agreed. Applying
the rule would therefore refuse a legitimately completed zero-charge lease and add nothing for the
others. For a one-shot escrow, the duration is §4's full confirmed-to-terminal span.

*Correction (2026-12-10, found in review of PR #323):* this paragraph first claimed that a one-shot
escrow's `cumulative_charged` "stays at zero by construction", quoting the field's doc comment.
That is wrong against the code (`complete_and_payout` adds `charged_amount`). The owner's decision,
streaming only, is unchanged; only its justification is corrected. The other Amendment 1 conditions (payer is consumer, settled in the provider's favour,
dispute window closed, dispute resolved) apply to both kinds.

### Effect on the rest of this ADR (applied at acceptance)

- **§4, duration row:** "clipped to the escrow's last charged-period block (Amendment 2 §2), for
  streaming escrows only".
- **Tests required**, additions to Amendment 1's list:
  8. A non-Agent third party settles a lease, and the points go to the lease's provider, not to
     the caller.
  9. The call pays its fee: `Pays::Yes`, with no refund on success.
  10. A one-shot `Completed` escrow with `cumulative_charged = 0` is eligible and rewarded for the
      full span. A streaming escrow with `cumulative_charged = 0` is refused.
  11. The streaming clip uses the new block field. A final period charged through
      `complete_and_payout` moves it, and a `resolve_dispute` does not.
  12. The escrow migration is versioned and panic-free, and initialises the field as described in
      §2.
- **Dependency:** slice 3 now includes the `pallet-escrow` field and its migration. That raises
  the runtime spec version and, because the stored layout changes but no call encoding does, the
  `transaction_version` stays as is, unless the slice also changes a call.

## Amendment 3 — fixed committees and bonded disputes (Accepted, 2026-12-21)

The owner chose these rules on 2026-12-21. They refine ADR-011 §5, ADR-018 and §2 above.

### 1. A round's committee is fixed at the round's first block

The pallet's `on_initialize` hook stores the active set as `RoundValidators[round]`, next to
`RoundSeed[round]`, and `committee()` draws from that stored set. A validator that registers,
exits or is suspended during a round does not change that round's seats; it counts from the next
round on. A seat whose holder is no longer active stays empty. Round 0 has no stored set and
draws from the live set. Stored sets are pruned with the seeds, so there are at most four, each
bounded by `MaxValidators`. Each closed round keeps its committee (`RoundCommittee`), so who may
dispute it does not depend on what has been pruned since.

### 2. A dispute carries a bond

- `dispute_round` reserves `DisputeBond` (100 units) from the disputer. It is burned only when
  governance rules against the dispute, and returned otherwise.
- Governance has `DisputeResolutionPeriod` blocks to rule (two voting periods, the timelock and
  the execution window). After that it cannot rule any more, and anyone may call `expire_dispute`
  (`call_index` 9), which rejects the dispute and **returns the bond**. The owner decided on
  2026-12-22 that a disputer does not pay for governance's silence.
- An account may have at most 3 disputes open (owner, 2026-12-22), and one per provider and
  dimension. Several accounts may contest the same provider and dimension at once, each on a
  different round: a single shared slot would let one party hold it for free until it expired.
  This replaces the earlier rule of one open dispute per provider and dimension.
- What an unruled dispute still costs others: the submitters' stake stays held while it is open,
  and a disputed latest score stays rolled back until the next round closes.
- A suspended validator cannot dispute, whatever seat it held in the round.

### 3. Stake stays held while a round can be challenged

`withdraw_unbonded` is refused for a validator whose submission was counted into a round that is
still inside its dispute window, or under dispute.

### 4. The score follows the latest closed round

Only the highest-numbered closed round of a provider and dimension writes its score. Closing an
older round afterwards records and rewards it without writing. A dispute rolls the score back,
and a rejection re-applies it, only while the disputed round is still the latest.

### Migration

`pallet-network-validator` moves to storage version 1: the upgrade stores the active set for the
round in progress and the one before it. A round disputed before the upgrade has no bond and is
settled without one. No round is recorded as the latest closed one until the first close after the
upgrade, so for a few rounds an older round closed late can write over a newer score until the
next close.

### Limits

- A round takes one dispute in its life, so a friendly dispute can take the place of the
  provider's own. Governance can still uphold it.
- Once the validators are the governing members (ADR-049), those counted in a disputed round also
  judge it. Abstaining is enough for the dispute to end unruled, and with a small validator set
  they can be the missing majority. There is no recusal rule.

### Tests required

Set changes during a round leave its seats unchanged; the bond is reserved, returned, burned and
required; the two limits on open disputes; no ruling after the period, and expiry only then; the score
under newer and older rounds; withdrawal refused while held and accepted afterwards; the
migration runs once.

## Amendment 4: what a round leaves in storage (Accepted 2026-12-23, decided by the coordinator under Florian's delegation)

### 1. Only registered providers are scored

`submit_evidence` refuses an account that is not a registered provider (`ProviderNotRegistered`).

### 2. A round that never closed can be cleared

`clear_round(provider, round, dimension)` (`call_index` 10) removes the submissions of a round once
it is past its closing window. Anyone may call it and pays its normal fee. It never touches a
round that can still close. It has no effect on scores, points or stakes.

### 3. A round that can no longer be disputed is cleared too

The committee and the counted submitters of a closed round serve disputes only. They are removed
once the dispute window is over and no dispute on the round is open, by `clear_round` or by the
closing of a later round of the same provider and dimension: each closing clears the one round that
has just left both windows. The round's result stays, because penalties and rewards read it. This
ends the "each closed round keeps its committee" of Amendment 3 §1.

### Tests required

An unregistered account cannot be scored; submissions are kept until the last block of the closing
window and removable from the next one; a second clearing is refused; a committee is kept during the
dispute window and while a dispute is open; closing rounds one after the other keeps the number of
stored committees constant.

## Amendment 5: availability proofs come one after the other (Accepted 2026-12-23, decided by the coordinator under Florian's delegation)

- `submit_proof` accepts only the sequence that follows the last accepted one. A lower one is a
  replay (`ProofSequenceReplay`), a higher one a gap (`ProofSequenceGap`). A provider reads the last
  sequence on chain and signs the next; a proof lost on the way is signed again with the same number.
- A proof never moves a provider's last heartbeat to an earlier block.
- The runtime still does not verify the provider's signature in a proof (unchanged).

Tests required: a gap is refused and the next number still accepted; an older observation leaves
the heartbeat where it is.

## Amendment 6: availability proofs leave the chain (Accepted 2026-12-24, decided by the coordinator under Florian's delegation)

Validator rounds (ADR-011) measure a provider's availability and score it. `submit_proof` recorded a
second figure that no program sent and no decision read, so it goes, and Amendment 5 ends with it.

- `pallet-availability` keeps one call, `submit_heartbeat` (call 0). Call indices 1 to 3 are not used
  again.
- `LatestProof` and `LastProofSequence` are cleared once by a migration (storage version 1 to 2). The
  heartbeats stay.
- `ProofOrigin` is removed. A validator's signed evidence in a round is the only availability
  statement on chain.
- The Control Plane's provider view shows the reward points; its proof fields are removed.

`transaction_version` moves, because a call is gone. Rollback is a runtime upgrade that adds the call
back with empty storage.

Tests required: indices 1 to 3 do not decode; the migration clears both maps, keeps the heartbeats
and runs once.

## Amendment 7: the reward waits while the escrows are paused

Status: Accepted, 2026-12-30, by the coordinator under the repository owner's delegation. In force from runtime version 48.

§4 settles the reward once the payer can no longer contest the escrow. The payer's window stops while the
escrows are paused and starts again when the pause ends (ADR-029). The reward now follows the same
clock: during a pause it is refused with `DisputeWindowOpen`, and after it the window counts from the
block the pause ended, if that is later than the settlement.

Test: with a pause that covers the whole window, the reward is refused until a full window after the pause.

## Verification

Checked against source: `blockchain/pallets/network-validator/src/lib.rs:485-500,549-800,988-1010`;
`blockchain/pallets/availability/src/lib.rs:102-105,237-303,334-344`;
`blockchain/pallets/rewards/src/lib.rs:93-150,182`; `blockchain/runtime/src/lib.rs:458,467,525-535`;
`control-plane/internal/networkvalidator/round.go:11-44`; `control-plane/internal/blockchainbridge/`
(call-index constants and `rewards.go:26,40`; no caller of `issue_challenge` or `calculate_reward`).
Read: ADR-043 §5, ADR-046 §2, ADR-041 §2 (PR #219 branch).
