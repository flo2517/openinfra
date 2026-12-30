# ADR-049: Decentralized identity, governance, and validator operations

## Status

Accepted (by the repository owner, in-session on 2026-12-08 — « Owner decision (2026-12-08):
**accept after alignment** ... Once those are pushed, I'll mark it Accepted with the decisions above
and merge », PR #219 comment). The alignment the owner required is applied in this revision:
renumbering to `049`, the §2 origin map updated against ADR-043/047, the proposal anti-spam bound
added, the ADR-048 key-algorithm line added to §4, and the branch rebased on `main`. Merged as
Accepted via PR #219.

**Amendment 4 (Accepted, 2026-12-21).** The owner chose that a validator votes only after the sitting
validators have admitted it, on proposals created from then on. See Amendment 4 below. On 2026-12-22
the owner accepted its rule for suspended members, and the answer to lost keys: six members with
backed-up keys now, offline recovery keys before real money (Amendment 5, design still proposed).

The owner settled every open question in the same comment, recorded verbatim:

| Open question | Owner decision (2026-12-08) |
|---|---|
| Threshold | **Two-thirds** of `ActiveValidatorSet`, one timelock (`VotingPeriod = 1,800`, `ExecutionDelay = 14,400`). A two-speed lane can be a later amendment. |
| Stake delegation | **Separate follow-up ADR**, as §6 proposes. |
| Rotation mechanism | **On-chain old→new link**, as §4 proposes. |
| Provider `AccountId` vs Agent key | **Keep them the same key.** ADR-044 (accepted) has the Agent sign `confirm_deployed_by_provider` with its identity key as the provider account, so separating them would need its own ADR. |
| `RewardOrigin` | **Superseded by ADR-047.** |
| Proposal anti-spam (settled in-session after merge, 2026-12-08: « Keep the cap of 4 ») | **Per-validator bound, `MaxActiveProposalsPerValidator = 4`**, as §1 proposes; no proposal deposit. |

**Numbering note.** `049` is the **final** number, assigned by the owner on PR #219 (2026-12-08):
*"the final number at acceptance is 049, the next free one, per ADR-012 §6's policy."* `041` was this
document's **working** number at submission (the next integer free against `origin/main` then; `040`
and `042` were being drafted in parallel on separate branches for unrelated issues). Per ADR-012
§6's numbering policy an unplanned ADR takes the next integer at acceptance; the owner has now done
so. Every reference below to "the ADR-023 gate" means *this* document fulfills that gate's
obligation. **External-reference note:** ADR-043 (§3, §6) and ADR-044 (Out of scope) cite this
design as "ADR-041" — its working number at their writing. Those references mean *this* document,
arriving as `049`; those files are not edited here (this document's one-file scope), and the mapping
is recorded so the stale number is never read as a missing document.

## Context

Issue #36 ("Decentralize identity, governance, and validator operations", milestone v3.0,
priority:high, labels `component:blockchain`, `component:validator`, `type:security`) asks, in its
own words, to *"Define how providers, Network Validators, users, and operators participate without
a single administrative authority,"* with six acceptance criteria:

1. decentralized identity and key rotation/recovery for every role;
2. stake/delegation, validator admission, challenge assignment, disputes, slashing, and appeals;
3. governance-controlled runtime/protocol upgrades with timelocks and emergency constraints;
4. chain authorities are independently operated and not confused with the Network Validator role;
5. Sybil, collusion, censorship, bribery, key compromise, and governance capture threat tests;
6. transparent on-chain policies, audit trails, and documented jurisdiction/privacy boundaries.

This is ADR-012 §5's **Stage 1** ("decentralize authority", v3.0) taken at its deepest point: every
other Stage 1 issue removes one specific central trust; #36 removes the last one — the single
administrative authority itself. Since this draft was written, **ADR-043 (accepted)** fixed the end
state that makes this concrete: the Control Plane becomes an optional, untrusted Portal with no
authority and no place on any required path, and ADR-043 §3's role table names **this ADR** as the
gate for "Governance / upgrades — Validator quorum + timelock," cites **ADR-041 §3's bond-gated
`activate()`** as the mechanism for the Provider-join row (K1), and ADR-043 §6's Stage 1 exit
criteria require that *"no `EnsureRoot` origin is held by the Control Plane outside ADR-041's
bounded emergency set"* (`docs/adr/043-control-plane-optional-end-state.md:148-168,209-215`).
This document is that gate and that bounded emergency set.

### The trusted roots that exist today, read directly from source

**One sudo key, and it is the Control Plane's bridge account.** `pallet_sudo` sits at runtime index
2 (`blockchain/runtime/src/lib.rs:177-178`, configured at `:338-339`). The sudo key is the Control
Plane's own bridge/sudo account — `control-plane/cmd/controlplane-admin/main.go:33` states it is
"the only account endowed at genesis," and `:293-304` requires `SUBSTRATE_SIGNER_KEY_FILE` to be
"the Control Plane's own bridge/sudo credentials" for the very call (`resolve_dispute`) that is
`SuspensionOrigin`-gated. The bridge wraps every privileged call in `Sudo::sudo` before submitting
it: `control-plane/internal/blockchainbridge/registrar.go:58` (`sudoPalletIndex = 2`), and the
sudo-wrap appears at `:161` (lease `Completed`), `:254` (lease `Active`), and `:445` (the entire
provider onboarding sequence — see below). `control-plane/cmd/networkvalidator/main.go:10-16`
documents the same boundary from the validator side: the validator daemon signs with its own
operator-supplied key and is "never sudo-wrapped, never routed" through the bridge, because the
governance-gated calls are reachable only by the bridge/sudo account.

**Eleven `EnsureRoot` origins today, plus two already-decentralized ones.** Every privileged origin
still gated to the sudo key is `frame_system::EnsureRoot` bound to it
(`blockchain/runtime/src/lib.rs`, line numbers post-rebase on `main`):

| Origin | Pallet | Line | What it gates today |
|---|---|---|---|
| `RegistrationOrigin` | provider-registry | `:399` | `register_provider_for` — the bridge registers a provider on its behalf |
| `StatusOrigin` | provider-registry | `:400` | `set_status` — the bridge moves any provider through `Registered → Verified → Active → Suspended → Removed` |
| `AnnounceOrigin` | resource-market | `:417` | `announce_offer_for`/`remove_offer_for` — the bridge publishes an offer on a provider's behalf |
| `LeaseOrigin` | lease | `:460` | `update_lease_state` — the bridge moves any lease to `Active`/`Completed` |
| `RewardOrigin` | rewards | `:481` | reward accrual for a provider |
| `ChallengeOrigin` | availability | `:490` | `issue_challenge` — the bridge issues on-chain challenges |
| `SuspensionOrigin` | network-validator | `:583` | `suspend`/`reinstate` **and** `resolve_dispute` (`blockchain/pallets/network-validator/src/lib.rs:655,675,915`) |
| `DisputeOrigin` | escrow | `:682` | escrow dispute resolution |
| `PauseOrigin` | escrow | `:684` | the emergency circuit breaker |
| `FeeGovernanceOrigin` | escrow | `:687` | `set_fee_basis_points`/`set_treasury_account` |
| `SlashAppealOrigin` | provider-slashing | `:784` | `resolve_slash_appeal` (`blockchain/pallets/provider-slashing/src/lib.rs:477-483`) |
| `UpdateOrigin` | reputation | `:471` | **already `EnsureActiveValidator`** — ADR-011 decentralized routine scoring |
| `ProofOrigin` | availability | `:493` | **already `EnsureActiveValidator`** — ADR-011 decentralized proof submission |

ADR-047 (accepted 2026-12-08) removes two of the eleven at rollout — `ChallengeOrigin` (§3) and
`RewardOrigin` (§4/§7 step 4) — but both are still present on `main` today, so the table above
describes the current runtime, not the post-ADR-047 one. The pallet's own comments name the
deferral explicitly: `pallet-network-validator`'s `SuspensionOrigin` is "root-gated for the MVP; a
validator committee/governance origin is ADR-011 §5 follow-up work, not decided by this pallet yet"
(`blockchain/pallets/network-validator/src/lib.rs:557-559`), and `pallet-provider-slashing`'s
`SlashAppealOrigin` is "`EnsureRoot` for the MVP, the same reused-origin choice every
dispute/suspension path in this runtime already makes"
(`blockchain/pallets/provider-slashing/src/lib.rs:197-200`).

**Four accepted ADRs explicitly handed this exact problem to #36.** ADR-018's Consequences:
*"EnsureRoot is one key... Decentralizing this origin remains ADR-023's job, not this ADR's"*
(`docs/adr/018-slashing-and-economic-penalties.md:124-127`). ADR-029: the voting/proposal mechanism
is *"ADR-023's job, still not accepted"*
(`docs/adr/029-metering-billing-escrow-settlement.md:410`). ADR-036's Consequences: both
provider-slash backstops are *"currently resolved by EnsureRoot — the same single-key governance
risk... explicitly hand off to ADR-023/#36"*
(`docs/adr/036-provider-slashing-economics.md:363-367`). And ADR-047's Amendment 1 names the
residual this ADR closes directly: *"**Residual: `resolve_dispute` is still `DisputeOrigin =
EnsureRoot`** (ADR-029 §4.5). Rewards on disputed leases therefore wait on root adjudication until
ADR-041 or ADR-023 replaces that origin"* (`docs/adr/047-validator-driven-challenges-and-derived-
rewards.md:270-272`). ADR-038's `SchedulingModeOrigin` is `EnsureRoot`
(`docs/adr/038-on-chain-workload-orchestration.md:521-527`) and now exists in `pallet-scheduling`
(PR #250, slice 1b) — another root origin this ADR's governance origin receives.

**What the Control Plane actually does with that root today.** `Registrar.EnsureActive`
(`control-plane/internal/blockchainbridge/registrar.go:393-457`) is the whole provider-onboarding
authority in one function: if the provider is unregistered it sudo-wraps `register_provider_for`,
then sudo-wraps `set_status(Registered → Verified)`, then sudo-wraps `set_status(Verified → Active)`
(`:421-451`, all three steps through `submitSigned` with the `Sudo` prefix at `:445`). One key, one
process, decides every provider's entire on-chain lifecycle. Notably, `:423-425` passes the
provider's Ed25519 public key as **both** the `AccountId` and the `public_key` argument — the
provider's chain account *is* its Agent identity key today (see Decision §4, where the owner has
now ruled that this stays).

**What is already decentralized, and must not be re-centralized.** ADR-011 already moved
`reputation::UpdateOrigin` and `availability::ProofOrigin` from `EnsureRoot` to
`EnsureActiveValidator` (`blockchain/runtime/src/lib.rs:471,493`), and the whole scoring pipeline —
`register_validator` (self-service, stake-bonded,
`blockchain/pallets/network-validator/src/lib.rs:551-590`), deterministic `committee` assignment
(`:988-1005`), quorum-gated `close_round` (any active validator, `:776-850`), `dispute_round`
(provider or committee member, `:860-898`), and ADR-018's upheld-dispute slashing
(`:1072-1108`) — runs without the sudo key. The bounded, enumerable, stake-bonded
`ActiveValidatorSet` (`:290-296`, `MaxValidators = 256`, `blockchain/runtime/src/lib.rs:228`) is the
runtime's one existing multi-party body. This ADR builds on it rather than beside it.

### The dependency this ADR carries for v4.0, re-framed after ADR-043/044

ADR-012 §5 made Stage 2 contingent on this work: peer authentication in the P2P mesh cannot rest on
a Control-Plane-issued allowlist once the Control Plane is out of the packet path
(`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:180-184`). ADR-043 §5 reshaped the
gates around this: it **split "Agent chain access and pull dispatch" out of ADR-020 into its own
Stage 1 gate** (accepted as ADR-044), and narrowed ADR-020 to the mesh/DHT gate (Stage 2–3) minus
agent chain access (`docs/adr/043-control-plane-optional-end-state.md:197-208`). The dependency
survives, re-gated: ADR-043 §3's transport-security row requires peers to authenticate "with the
keys registered on-chain (Noise/libp2p-style), not with a Control-Plane CA," under ADR-020's mesh
gate (kill-test rows K4, K8). ADR-013's Control-Plane-pushed validator allowlist
(`docs/adr/013-network-validator-daemon.md:118-128`) is the *transitional* mechanism; the identity
model settled in Decision §4 — every role's identity is a key with an on-chain registry and a
rotation path, verifiable without the Control Plane — is the substrate ADR-020 will consume. This
ADR grants the Agent no chain access itself; ADR-044 (accepted) already lifts `AGENTS.md`'s
"direct Agent-to-chain access" prohibition for its §2 scope (finalized reads of listed storage plus
listed provider-signed extrinsics), and ADR-044's Out of scope explicitly defers provider
self-registration/activation to *"ADR-041 §3's `activate()`"*
(`docs/adr/044-agent-chain-access-and-pull-dispatch.md:290-298`).

## Decision

### 1. Governance mechanism: a quorum over the existing bonded validator set — not `pallet-collective`

**Chosen: a new `pallet-governance` whose membership is the existing `ActiveValidatorSet`, acting
by proposal + vote + quorum + timelock.** This is the mechanism ADR-043 §3's role table already
names for "Governance / upgrades — Validator quorum + timelock," gating it on this ADR
(`docs/adr/043-control-plane-optional-end-state.md:168`). Rejected: `pallet-collective` (or any
separate council membership), for four grounded reasons:

1. **The runtime already has the body.** `ActiveValidatorSet` is a bounded, enumerable,
   stake-bonded set kept in step with `Validators` on every status transition
   (`blockchain/pallets/network-validator/src/lib.rs:290-296,951-970`), with a deterministic
   selection function (`committee`, `:988-1005`) and an established quorum discipline
   (`MinQuorum = 3`, `TargetCommitteeSize = 5`, `blockchain/runtime/src/lib.rs:226-227`). A
   governance body built on it inherits admission, bonding, slashing, and the bounded-iteration
   guarantee for free.
2. **Admission and Sybil resistance already exist.** `register_validator` is self-service and bonds
   `MinValidatorStake = 1,000` (`blockchain/runtime/src/lib.rs:221`;
   `blockchain/pallets/network-validator/src/lib.rs:551-590`), with the three-way
   reserve-contamination guard ensuring an account holds at most one of {Network Validator, escrow
   payer, bonded provider} (`blockchain/pallets/provider-registry/src/lib.rs:15-28`, ADR-036 §5).
   `pallet-collective` membership is an unbonded list: it would need its own admission and Sybil
   story built from nothing, and a council member would carry no stake at risk.
3. **`pallet-collective` is not wired in today.** Confirmed by grep: the runtime's only governance
   primitive is `pallet_sudo` (`blockchain/runtime/src/lib.rs:177-178,338-339`); `pallet-collective`
   appears only transitively in `Cargo.lock`. Adding it means a new pallet, a new membership list,
   and a new voting convention — none of which carry this repo's quorum/trimmed-mean/confidence
   conventions (ADR-011 §5, ADR-036 §2-§3).
4. **A separate council would be unaccountable.** A council that does not score providers but
   governs them has no overlap with the slashing machinery: a corrupt council member risks nothing.
   A governance body drawn from the bonded validator set risks its bond on the adjudications it is
   already subject to (ADR-018's `resolve_dispute(uphold)` slashing,
   `blockchain/pallets/network-validator/src/lib.rs:1072-1108`).

**The concrete shape** (mechanism level; exact storage layout is implementation detail; threshold
and timelock values are the owner's 2026-12-08 decisions, recorded in Status):

- `propose(origin, call)` — `ensure_signed`; **only an active validator may propose** (the owner's
  2026-12-08 premise: *"Only validators propose, which already bounds who can spam"*), checked by
  the same `NetworkValidatorInspector::is_active` trait the vote uses
  (`blockchain/pallets/network-validator/src/lib.rs:110-115`). This narrows this draft's original
  "any signed account" — the change is recorded here so it is visible. Proposals are public events
  from the first block they exist (audit trail, criterion 6).
- `vote(origin, proposal_id, approve)` — `ensure_signed`; only an active validator may vote.
  Stake-bonded membership is the Sybil barrier; no new admission.
- **Threshold (owner-settled): two-thirds** of the *current* active set — a proposal passes when
  `approvals * 3 >= 2 * active_validator_count`, computed at vote time from
  `ActiveValidatorSet::get().len()` via a new narrow count trait mirroring the existing
  inspector-trait pattern, integer-only (no floats, `AGENTS.md`).
- **Anti-spam bound on proposals (owner directive, 2026-12-08).** The owner required, on top of
  validator-only proposal: *"add either a per-validator bound on active proposals or a refundable
  proposal deposit under a dedicated `HoldReason`, following ADR-046 §3"* (PR #219 comment).
  **Decision: a per-validator bound on simultaneously-active proposals** —
  `MaxActiveProposalsPerValidator = 4` (value settled by the owner). Rationale: it bounds governance weight
  without inventing a new fund flow, and it follows the idiom ADR-046 §4 already establishes for
  bounding unconfirmed work (*"A per-account bound on unconfirmed requests"*,
  `MaxPendingPerConsumer`, proposed 16, `docs/adr/046-transaction-fees-and-anti-spam.md:120-126`):
  a **bound, not a deposit**. The named alternative — a refundable proposal deposit under a
  dedicated `HoldReason` via `fungible::MutateHold` (ADR-046 §3's mechanism, never
  `Currency::reserve`, `docs/adr/046-transaction-fees-and-anti-spam.md:106-118`) — remains available
  if the owner prefers explicit ADR-046 alignment; it costs a new hold-reason class and a
  refund-path test for a spam surface that validator-only proposal plus a bound already closes.
  **Owner-settled (2026-12-08): the bound, value 4.**
- **Bootstrap floor**: governance is inert below `MinQuorum = 3` active validators
  (`blockchain/runtime/src/lib.rs:226`) — below that, the bounded emergency root path (Decision
  §7) operates. This is ADR-012 §2's "bootstrap centralization" cross-cutting threat
  (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:81-84`) handled by stating the
  degraded behavior honestly rather than pretending a 1-of-1 quorum is decentralized — the same
  honesty ADR-043 §8 requires of liveness below `MinQuorum`.
- **Timelock (owner-settled): one timelock for all governance actions.** `VotingPeriod = 1,800`
  blocks (~3 hours at 6s blocks) after which an unresolved proposal expires; `ExecutionDelay =
  14,400` blocks (~1 day at 6s blocks — the repo's existing "~1 day" convention, shared by
  `ValidatorUnbondingPeriod`, `ProviderUnbondingPeriod`, and `SlashAppealWindow`,
  `blockchain/runtime/src/lib.rs:275,299`) between threshold-reached and executable. A two-speed
  lane (faster for adjudication, slower for economics) is deferred to a later amendment per the
  owner. Execution itself is permissionless once both windows close — the same pattern ADR-036's
  `execute_slash` already uses (`blockchain/pallets/provider-slashing/src/lib.rs:504-532`).
- Every state change emits an event (`Proposed`, `VoteCast`, `Approved`, `Executed`, `Expired`) —
  the transparent audit trail criterion 6 names. No personal data ever enters an event: proposals
  carry a call hash and an `AccountId`, never a name, email, or jurisdiction (ADR-012 §3's one-way
  rule, `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:119-122`).

**Execution plumbing, stated as a constraint rather than fixed here.** The migrated origins
(Decision §2) must be satisfiable by the governance pallet's execution path and **not** by the sudo
key once a migration completes — otherwise the decentralization is operational discipline only,
which #36 does not accept, and which ADR-043 §6's Stage 1 exit criterion ("no `EnsureRoot` origin is
held by the Control Plane outside ADR-041's bounded emergency set") would fail. The concrete
mechanism (a new `RawOrigin` variant satisfied only by the governance pallet's execution, versus an
internal-dispatch pattern) is implementation detail; the binding requirement is the
no-sudo-post-migration constraint, tested in Tests required §3.

**The conflict of interest, named.** Validators score providers *and*, under this design, govern
provider lifecycle. That is a real concentration, not a bug to hide. Its mitigations are exactly
the four this design already has: quorum (no single validator), timelock (no instant action),
transparency (every vote public and attributable), and the existing dispute/appeal machinery
(`dispute_round`, `appeal_slash`) plus the bounded emergency root path. What it does **not** solve
is a ≥2/3 colluding majority — Threat model §1 states that honestly.

### 2. Origin migration map

Each origin is classified per the owner's 2026-12-08 alignment: **migrated** to the governance
origin, **kept transitionally** (removed at the end of Stage 1 per ADR-043), **kept as bounded
emergency**, or **already removed by ADR-047**. The classification rule: *adjudication and
lifecycle-status moves go to governance; delegation the Control Plane legitimately performs during
the transition stays but is time-bounded by ADR-043's kill test; true emergencies stay root,
bounded.*

| Origin | Today (`main`) | Target | Rationale |
|---|---|---|---|
| `RegistrationOrigin` (provider-registry `:399`) | EnsureRoot | **Kept transitionally; removed at end of Stage 1 per ADR-043** | ADR-043 §3's Provider-join row: the Agent submits its own `register_provider`, bonds, and self-service activates (this ADR §3's `activate()`); `register_provider_for` stays as a Portal convenience. Kill test K1: a provider joins "using only its own key and a chain node" (`docs/adr/043-control-plane-optional-end-state.md:132,150`). Self-service `register_provider` already exists (`blockchain/pallets/provider-registry/src/lib.rs:331-334`). |
| `StatusOrigin` (provider-registry `:400`) | EnsureRoot | **Split** (Decision §3) | The core centralization: one key moves every provider through its lifecycle. Split into a kept delegation edge and governance/self-service edges. |
| `AnnounceOrigin` (resource-market `:417`) | EnsureRoot | **Kept transitionally; removed at end of Stage 1 per ADR-043** | ADR-043 §3's Offer-announcement row: self-service `announce_offer` already exists; `declare_offer_attributes` (ADR-038 §4) lands with PR #218. Kill test K1. Self-service `announce_offer`/`remove_offer` exist (`blockchain/pallets/resource-market/src/lib.rs:89-105`). |
| `LeaseOrigin` (lease `:460`) | EnsureRoot | **Kept transitionally; removed at end of Stage 1 per ADR-043** | ADR-043 §3's Lease-lifecycle row: transitions authorized by the tenant's or provider's own signature instead of `LeaseOrigin = EnsureRoot`. Lease creation moves to `schedule_workload` (ADR-038) and completion to the consumer-signed `request_completion` (ADR-045). Kill tests K2/K3. |
| `RewardOrigin` (rewards `:481`) | EnsureRoot | **Removed by ADR-047** | ADR-047 §4: `calculate_reward` is replaced by the permissionless `settle_provider_reward(lease_id)`, which reads every input from finalized state and pays **only for leases the tenant paid for** (Amendment 1's payment conditions: tenant-signed lease, escrow settled in the provider's favour, closed dispute window). §7 step 4 removes `RewardOrigin` after a one-release overlap with the root-gated `calculate_reward`. |
| `ChallengeOrigin` (availability `:490`) | EnsureRoot | **Removed by ADR-047** | ADR-047 §3: `pallet-availability::issue_challenge` and `ChallengeOrigin` are **removed**; validator rounds (ADR-011) are the challenge mechanism — validators challenge providers directly and submit attributable, bonded evidence. The provider-signed `submit_response` path goes with it. |
| `SuspensionOrigin` (network-validator `:583`) | EnsureRoot | **Migrated → governance** | The pallet's own comment names this as ADR-011 §5 follow-up (`:557-559`); ADR-018 handed it off (`docs/adr/018-slashing-and-economic-penalties.md:127`). Gates `suspend`/`reinstate` **and** `resolve_dispute` — both adjudication. |
| `DisputeOrigin` (escrow `:682`) | EnsureRoot | **Migrated → governance** | Escrow disputes are adjudication; ADR-029 named the voting mechanism as ADR-023's job (`docs/adr/029-metering-billing-escrow-settlement.md:410`). **This migration closes ADR-047 Amendment 1's named residual** (see below). |
| `PauseOrigin` (escrow `:684`) | EnsureRoot | **Kept — bounded emergency** | Its stated purpose is the "emergency circuit breaker" (`:683`). A quorum-gated pause can be delayed or censored mid-incident. Stays root, but the sudo key migrates off the CP bridge (Decision §7) and every use is an audited event. This is the "bounded emergency set" ADR-043 §6's Stage 1 exit criterion names. |
| `FeeGovernanceOrigin` (escrow `:687`) | EnsureRoot | **Migrated → governance + timelock** | Economics parameter changes are exactly what ADR-012 §2's governance row demands be "Bounded, timelocked, auditable" (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:73`). |
| `SlashAppealOrigin` (provider-slashing `:784`) | EnsureRoot | **Migrated → governance** | Appeals are adjudication; ADR-036 §6 handed this off (`docs/adr/036-provider-slashing-economics.md:363-367`). |
| `SchedulingModeOrigin` (pallet-scheduling) | EnsureRoot — **exists since #250, root-gated, ADR-038 §8 rollback flag** | **Migrated → governance** | ADR-038 §8 describes the kill switch as governance-halted (`docs/adr/038-on-chain-workload-orchestration.md:521-527`); with this ADR's origin existing, it wires to the governance origin, not root. It exists in `pallet-scheduling` since PR #250 (slice 1b). |
| `UpdateOrigin` (reputation `:471`) | EnsureActiveValidator | **Unchanged** | Already decentralized by ADR-011. |
| `ProofOrigin` (availability `:493`) | EnsureActiveValidator | **Unchanged** | Already decentralized by ADR-011. |

**`DisputeOrigin` closes ADR-047 Amendment 1's named residual.** Amendment 1 makes a provider's
reward for a *disputed* lease wait on escrow resolution: *"If the escrow was disputed, the
resolution paid the provider; settlement waits until it is resolved"*
(`docs/adr/047-validator-driven-challenges-and-derived-rewards.md:247`). It then names the residual
this ADR closes: *"**Residual: `resolve_dispute` is still `DisputeOrigin = EnsureRoot`** (ADR-029
§4.5). Rewards on disputed leases therefore wait on root adjudication until ADR-041 or ADR-023
replaces that origin. Undisputed leases, the normal case, need no root action"*
(`:270-272`). The residual risk is that whether a provider is paid for a disputed lease hinges on a
**single root key's** adjudication — a compromised or captured sudo key could unilaterally decide
disputed-lease rewards. Migrating `DisputeOrigin` to the governance origin replaces that
single-key adjudication with a quorum, a timelock, and public events, so disputed-lease rewards
wait on governance, not on root. Undisputed leases — the normal case — need no root action either
before or after this migration.

### 3. The provider lifecycle split — reworking `EnsureActive`

`Registrar.EnsureActive` sudo-wraps three status moves today
(`control-plane/internal/blockchainbridge/registrar.go:421-451`). After migration the lifecycle
splits along the same line Decision §2 uses. ADR-043 §3's Provider-join row (kill test K1) already
names this ADR's mechanism as the destination: *"The Agent submits its own `register_provider`,
bonds and self-service activation (ADR-041 §3's bond-gated `activate()`); `register_provider_for`
stays as a Portal convenience"* (`docs/adr/043-control-plane-optional-end-state.md:152`).

- **`Registered → Verified` stays CP-delegated, transitionally** (on the existing `StatusOrigin`).
  It attests that the Control Plane completed its off-chain identity verification (the
  `BeginJoin`/`CompleteJoin` ceremony, `control-plane/internal/providerjoin/service.go`) — a
  registration-adjacent act, and the CP is legitimately the identity introducer during the
  transition. Removed at the end of Stage 1 per ADR-043, when K1 requires a provider to join "using
  only its own key and a chain node."
- **`Verified → Active` becomes self-service, bond-gated.** The provider's own account calls a new
  `activate()`, gated on the exact precondition ADR-036 §1 already enforces — bond ≥ `MinStake`
  (`blockchain/pallets/provider-registry/src/lib.rs:354-361`). This removes the Control Plane from
  the scheduling-gate edge: **the CP can no longer make a provider `Active` unilaterally.** The
  submission is authorized by the provider's own key signature over a domain-separated message,
  verified on-chain — the same "signature is the authorization, relayer is incidental" shape ADR-039
  §3 already establishes for provider-attested events
  (`docs/adr/039-replicated-off-chain-data-plane.md:248-254`). Under ADR-044 as accepted, the
  Agent's write set is lease-scoped (`confirm_deployed_by_provider` plus a failure report,
  `docs/adr/044-agent-chain-access-and-pull-dispatch.md:125-149`); ADR-044's Out of scope explicitly
  defers provider self-registration/activation to this ADR's `activate()`, noting *"the Agent can
  submit it once both ADRs are accepted, but this ADR does not design it"*
  (`docs/adr/044-agent-chain-access-and-pull-dispatch.md:296-297`). So once this ADR is accepted,
  the Agent submitting its own `activate()` is enabled by ADR-044's note; until the scope extension
  lands, the call is Portal-relayed (any relayer may submit a provider-signed call). Named, not
  assumed.
- **`Active → Suspended`, `Suspended → Active`, `→ Removed` migrate to governance.** These are the
  punitive/lifecycle edges — adjudication, the category Decision §2 moves. (The force-suspend path
  inside `slash_bond`, `blockchain/pallets/provider-registry/src/lib.rs:584-600`, is an internal
  entry point, not a `set_status` call, and is unaffected.)

`EnsureActive`'s sudo-wrapped `set_status` steps are therefore reworked, not deleted: the CP keeps
the `register_provider_for` + `Verified` steps (transitionally) and stops sudo-wrapping the rest.

### 4. Identity: rotation and recovery for every role

ADR-012 §4 already prescribes the rule this section implements: *"Rotation is an on-chain link from
old key to new key, authorized by the old key, with the same bounded-window and replay rules as
above. Loss of a key without a prior rotation is not recoverable and must be documented as such —
no escrow, no backdoor"* (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:154-160`).
The owner settled the mechanism on 2026-12-08: **the on-chain old→new link** (Status table). The
repo's identity idiom is unchanged: **the account that signs is the identity** (ADR-011 §1,
`docs/adr/011-network-validator-protocol.md:39-41`); no new PKI is introduced for any chain role
(the one deliberate exception ADR-027 made — a short-lived TLS leaf key distinct from the identity
key, `docs/adr/027-mtls-pki-enrollment-rotation-revocation.md:137-144` — is about the mTLS
transport, not the chain identity, and is untouched here).

**Key algorithms (ADR-048, accepted 2026-12-08).** Every rotation target and every governance-
related key is **Ed25519/sr25519, never a NIST curve** (P-256/P-384/P-521) — ADR-048's prohibition,
now in `AGENTS.md`'s Security section (`docs/adr/048-no-nist-p256.md`). On-chain validator and
governance keys are sr25519/Ed25519 only (the chain already standardizes on these,
`blockchain/node/src/chain_spec.rs`, per ADR-048's Context); key agreement is X25519, or hybrid
X25519MLKEM768 for TLS. No governance or rotation path may introduce a NIST-curve key.

**The provider chain account and Agent identity key stay the same key (owner-settled).** This draft
surfaced the conflation — `EnsureActive` passes the provider's Ed25519 public key as both the
`AccountId` and the `public_key` argument (`control-plane/internal/blockchainbridge/registrar.go:
423-425`), and `Provider.public_key` stores that same key
(`blockchain/pallets/provider-registry/src/lib.rs:215-219`) — and asked whether to separate them
per ADR-027's leaf/identity reasoning. The owner ruled on 2026-12-08: **keep them the same key**,
because *"ADR-044 (accepted) has the Agent sign `confirm_deployed_by_provider` with its identity key
as the provider account, so separating them would need its own ADR"* (Status table). ADR-044's Out
of scope agrees, deferring the split to *"ADR-041's open question"*
(`docs/adr/044-agent-chain-access-and-pull-dispatch.md:298`) — which this owner decision answers.
The conflation is therefore a settled design point, not an open gap.

**Per-role rotation and recovery:**

- **Provider chain key** (the `AccountId`): rotation authorized by the old key, via the
  **on-chain old→new link** (owner-settled). The new account gains authority over the old identity's
  records (which stay keyed by the original `AccountId`, so reputation, leases, and bonds are
  preserved by construction — ADR-012 §4's "a Worker rotating keys must keep its reputation and
  leases"); the link carries a bounded window and the old key can relinquish it.
- **Provider Agent identity key** (`Provider.public_key`, the key that signs metering/event evidence
  per ADR-029/039, and — per the owner's ruling above — the same key as the chain `AccountId`): a
  new `rotate_provider_key(provider, new_public_key, agent_signature)` — **permissionless
  submission, authorized by the Agent's own Ed25519 signature** over a domain-separated message
  carrying a nonce and a deadline (ADR-012 §4's replay rules), verified against the current
  `Provider.public_key`. This makes Agent-key rotation **Control-Plane-independent** — the CP is no
  longer the only party who can rotate a provider's signing identity.
- **Network Validator key**: the same link mechanism on `pallet-network-validator`, with the
  invariant ADR-012 §4 states explicitly — *"a validator must keep its stake and its unbonding
  position"* (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:156-158`). The
  `Validators` record, the reserved stake, and the `ActiveValidatorSet` entry move to the new
  account atomically; because `ActiveValidatorSet` is order-preserving (committee selection indexes
  into it, `blockchain/pallets/network-validator/src/lib.rs:961-970`), the move replaces in place,
  never removes-and-repushes. Keys are sr25519/Ed25519 only (ADR-048, above).
- **Control Plane bridge / sudo key**: today the sudo key *is* the bridge account
  (`control-plane/cmd/controlplane-admin/main.go:33,293-304`). End-state per Decision §7: the sudo
  key migrates to an **independent emergency key** held by no single Control Plane process, and
  `pallet_sudo::set_key` becomes reachable only through the governance path (timelocked), so the
  bridge account no longer *is* the root.
- **Tenant**: ADR-045 (accepted 2026-12-08) settles tenant on-chain identity — the lease's
  `consumer` **is** the tenant's own account, an `AccountId` controlled by the tenant's wallet
  (Ed25519 or Sr25519), with no personal data attached (`docs/adr/045-tenant-identity-and-spec-
  delivery.md:63-81`). This ADR's tenant rotation path builds on that settled identity rather than
  re-opening it; the custodial bridge path ADR-045 §1 keeps during transition is the same
  transitional delegation Decision §2 time-bounds for the other origins.
- **Chain Authority** (Aura/GRANDPA): #36 criterion 4 asks that chain authorities be "independently
  operated and not confused with the Network Validator role." The vocabulary separation already
  exists (ADR-012 §2, `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:51-52`); this
  ADR adds the operational constraint that authority operators be independent of the Control Plane
  operator and that the sudo key not be held by the same party. The dev testnet runs a single
  authority today (ADR-009); multi-party production authority operation is a deployment-stage
  concern, settled here as policy and named as required before v3.0 can claim "independently
  operated" — not designed as a runtime mechanism here.

**No escrow, no backdoor** (ADR-012 §4, permanent; ADR-043 §8 restates it for tenants): key loss
without a prior rotation is unrecoverable and is documented as such, for every role.

### 5. Validator operations: admission, assignment, disputes, slashing, appeals

- **Admission** stays self-service and stake-bonded (`register_validator`,
  `blockchain/pallets/network-validator/src/lib.rs:551-590`). No governance gate on admission —
  gating it would re-centralize exactly what #36 removes; the bond *is* the Sybil barrier. The
  three-way reserve-contamination guard (at most one of {validator, provider, escrow payer} per
  account) is unchanged.
- **Challenge assignment** is unchanged: deterministic `committee` from `ActiveValidatorSet`
  (`blockchain/pallets/network-validator/src/lib.rs:988-1005`, ADR-011 §1). ADR-047 §1-§2 strengthens
  this — rounds are defined by the runtime and committees become unpredictable until their round
  starts — but the assignment machinery this ADR inherits is the same. The known predictability
  limitation (no VRF on Aura) is addressed by ADR-047 §2's round-seed design, not re-opened here.
- **Disputes**: `dispute_round` unchanged (provider or committee validator, `:860-898`);
  `resolve_dispute` migrates from `SuspensionOrigin` (EnsureRoot) to the governance origin
  (Decision §2) — the adjudication ADR-011 §5 and ADR-018 both deferred. The escrow-side
  `resolve_dispute` (`DisputeOrigin`) migrates too, closing ADR-047 Amendment 1's residual (§2
  above).
- **Slashing and appeals**: `record_breach`/`execute_slash` stay permissionless
  (`blockchain/pallets/provider-slashing/src/lib.rs:359,510`); `appeal_slash` stays self-service
  (`:441`); `resolve_slash_appeal` migrates `SlashAppealOrigin` to the governance origin (ADR-036
  §6). Validator-side slashing on an upheld dispute (ADR-018) is unchanged.
- **Validator exit** (`request_exit`/`withdraw_unbonded`, `:598,629`) is unchanged — self-service,
  unbonding period, slash-then-exit race guarded (ADR-036 §6).

### 6. Stake/delegation: settled as far as this ADR goes, delegation named as follow-up

#36's criterion 2 names "stake/delegation." **Stake is settled**: bonding, slashing, and appeals all
exist per account (ADR-011/018/036), and the governance origin of Decision §1 is stake-attested —
membership *is* the bonded set, so governance power already carries skin-in-the-game. **Delegation**
(stake from non-operating accounts to validators, the Polkadot-nominator model) is **deliberately
not designed here** — the owner confirmed on 2026-12-08: *"Separate follow-up ADR, as §6 proposes"*
(Status table). The three grounded reasons stand: (i) no staking/delegation pallet exists to extend
(`pallet_grandpa`'s `MaxNominators = 0`, `blockchain/runtime/src/lib.rs:332`; there is no
`pallet-staking` in the runtime); (ii) `Balance` is not pegged to any real-world unit (ADR-029 §12,
ADR-036 §3), and this repo's own discipline refuses to calibrate economic parameters without one;
(iii) delegation changes the capture analysis of Decision §1 (voting power would become proportional
to delegated stake, a plutocracy axis that deserves its own review). This is the single largest
scoped-out item of #36, named as such rather than buried.

### 7. Runtime/protocol upgrades, emergency constraints, and the sudo key's end state

- **Runtime/protocol upgrades become governance actions** (#36 criterion 3): `sudo set_code` is
  executed only through a governance proposal — quorum, `VotingPeriod`, `ExecutionDelay` timelock,
  public events. The sudo key does **not** retain the ability to upgrade the runtime outside that
  path; an upgrade is never an emergency action.
- **The emergency path is bounded to a named set**: `PauseOrigin` (the escrow circuit breaker,
  `blockchain/runtime/src/lib.rs:683-684`) and any call this ADR explicitly classifies as
  emergency. Every emergency use is an on-chain event (audit trail). This is ADR-012 §2's governance
  row made literal: "Bounded, timelocked, auditable emergency action" — not silent or instant
  change (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:73`). It is also exactly
  the "bounded emergency set" ADR-043 §6's Stage 1 exit criterion references: *"no `EnsureRoot`
  origin is held by the Control Plane outside ADR-041's bounded emergency set"*
  (`docs/adr/043-control-plane-optional-end-state.md:214-215`).
- **The sudo key migrates off the Control Plane bridge** to an independent emergency key
  (Decision §4), and `pallet_sudo::set_key` itself becomes governance-reachable (timelocked), so the
  root key is no longer a single operator's standing credential.

### 8. Staged rollout and rollback (ADR-012 §7)

Per ADR-012 §7 — *"Every stage must keep its predecessor operable for one release"*
(`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:245-250`) and *"Stage 1 replaces one
sudo key with a governance process... accepted and time-bounded, not ignored"* (`:241-244`):

- **Stage A** — `pallet-governance` exists; every origin unchanged (root still used for everything);
  the pallet is inert (no proposals). Nothing breaks.
- **Stage B** — the adjudication origins migrate first: `SuspensionOrigin`, `DisputeOrigin`,
  `SlashAppealOrigin`, `FeeGovernanceOrigin`. These are the four ADR-018/029/036 explicitly handed
  off, and `DisputeOrigin`'s migration closes ADR-047 Amendment 1's residual (§2). Root remains for
  everything else and for the emergency set.
- **Stage C** — `StatusOrigin` splits (Decision §3): the provider lifecycle loses its single-key
  authority.
- **Stage D** — the sudo key migrates to the independent emergency key; `set_code` becomes
  governance-only; the sudo key's non-emergency role ends.
- **Rollback**: the sudo key is **not deleted** at any stage — it remains able to satisfy `EnsureRoot`
  for one release after each migration, so a faulty governance implementation is recoverable by a
  root action. After one release, the only root path left is the bounded emergency set. Each stage's
  exit criteria: the governance quorum operational for one full release, zero capture incidents,
  zero missed timelocks, and the audit trail verified end-to-end. A stage that cannot be rolled back
  has not met its exit criteria (ADR-012 §7). This aligns with ADR-043 §7's transition rule:
  *"Rolling back a step means re-enabling the convenience path, never re-granting an authority that
  has been removed from the runtime"* (`docs/adr/043-control-plane-optional-end-state.md:233-235`).

### 9. Privacy and jurisdiction boundaries (#36 criterion 6)

The privacy boundary is ADR-012 §3's one-way rule, restated because governance touches it: no
personal data, no tenant payload, no secret, and no log ever goes on-chain — only hashes and
commitments (`docs/adr/012-decentralization-roadmap-and-trust-boundaries.md:119-122`). Governance
events carry a call hash and `AccountId`s, never a name, email, or jurisdiction. ADR-045 §1 already
applies this to tenant identity: *"No personal data is attached. The account is a public key,
nothing more"* (`docs/adr/045-tenant-identity-and-spec-delivery.md:72-74`). **Jurisdiction is a
documentation concern, not a runtime one**: no jurisdiction mapping exists anywhere in this
codebase today, and this ADR does not invent one; it is named as a documentation follow-up, not
solved. The audit trail (public events) is the transparency mechanism criterion 6 asks for; what it
deliberately does *not* include is anything that would let a governance action be tied to a natural
person.

## Threat model

Enumerated concretely, per this codebase's established convention (ADR-029 §9, ADR-036 §7, ADR-038
Threat model), and mapped to #36 criterion 5's named threats:

- **Governance capture (quorum collusion).** A ≥2/3 colluding majority of the bonded validator set
  can pass proposals. This is **not prevented** — it is made *observable* (public proposals, public
  votes, the `ExecutionDelay` timelock gives a reaction window) and *bounded* (no instant action, no
  code upgrades outside governance, the existing dispute/appeal machinery, and the bounded emergency
  root path as the last resort). The ultimate answer is ADR-012 §2's attestation work (#60/#61,
  ADR-022's gate), named here and not claimed. A *minority* below the threshold cannot pass anything
  — the threshold test is the line, and it is the same integer arithmetic the rest of this runtime
  uses.
- **Validator capture of the provider lifecycle.** Under Decision §3, a captured majority can
  suspend/reactivate/remove providers via the migrated `StatusOrigin` edges. Bounded by the same
  four mitigations (quorum, timelock, transparency, appeals) plus the fact that the *scheduling*
  gate (`Verified → Active`) is now self-service and bond-gated — a captured majority cannot
  unilaterally activate a provider either, only suspend one that is already active and bonded.
- **Censorship.** A captured quorum can stall governance by withholding votes (governance goes
  inert); the bounded emergency root path is the fallback. A Control Plane (now a Portal under
  ADR-043) can still censor by withholding *relays* — but under Decision §3 the CP can no longer
  censor by *status*, because activation is signature-authorized and permissionlessly submittable
  by any relayer, and ADR-044 lets the Agent act on finalized chain state directly.
- **Proposal spam.** Bounded by validator-only proposal plus the per-validator active-proposal bound
  (Decision §1, owner directive 2026-12-08). A validator cannot flood the proposal queue beyond
  `MaxActiveProposalsPerValidator`.
- **Bribery.** Votes are public and attributable (events), but a bribed vote is still a valid vote —
  this design does **not** slash bad governance votes (slashing is for wrong *scoring*, ADR-018).
  Named as a real, bounded gap: the mitigation is observability (timelock + public votes) and the
  appeal machinery, not a slash. Same class as ADR-012 §2's accepted operator-collusion gap, and
  ADR-047 Amendment 1's named self-dealing residual is the same shape on the reward side.
- **Sybil.** Admission is stake-bonded (`MinValidatorStake = 1,000`); a Sybil cluster must bond per
  account, and the three-way reserve-contamination guard prevents one account from holding multiple
  roles. Unchanged from today — this ADR adds no new free-admission surface. ADR-046 §4's
  per-account fee/deposit bounds compound this: every account must be funded for fees and deposits.
- **Key compromise.** Every role has a rotation path (Decision §4) that limits blast radius: a
  compromised provider Agent key is rotated by signature; a compromised provider chain account is
  rotated via the old-key link; a compromised validator key is rotated preserving stake and
  unbonding position; a compromised sudo key is the emergency path, whose migration (Decision §7)
  reduces its blast radius. No escrow, no backdoor (ADR-012 §4, ADR-043 §8).
- **Key-algorithm capture.** No governance or rotation key may use a NIST curve (ADR-048, Decision
  §4); an implementation that introduced one would violate `AGENTS.md`'s permanent Security rule,
  not merely this ADR.
- **Replay / identity.** Every rotation message carries domain separation, a nonce, and a deadline
  (ADR-012 §4); the `KeyRotation` link is atomic old→new, so a double-rotation race is rejected, not
  merged. The governance proposal/vote path reuses `frame_system`'s existing `CheckEra`/`CheckNonce`
  replay protection — no new replay scheme is invented (ADR-012 §4's explicit instruction).
- **Transition risk.** The root fallback is bounded (Decision §8): it survives one release per
  stage, then only the emergency set remains. The bootstrap floor (governance inert below
  `MinQuorum`) is stated, not hidden.

## Tests required (mapped to #36's criteria, the owner directives, and the v4.0 note)

1. **Governance quorum (criterion 2/3).** A proposal passes at exactly `⌈2N/3⌉` approvals within
   `VotingPeriod`; fails below; expires after `VotingPeriod`; executes only after `ExecutionDelay`
   (an execution attempted before the timelock closes is rejected).
2. **Governance capture (criterion 5).** A colluding minority below the threshold cannot pass a
   proposal; a ≥2/3 majority *can* — the test documents the accepted gap (Threat model §1), not a
   prevention. A bootstrap network below `MinQuorum` active validators has governance inert and the
   emergency root path operating.
3. **No-sudo-post-migration (the Decision §1 constraint, and ADR-043 §6's Stage 1 exit criterion).**
   After Stage B, the sudo key can **no longer** satisfy `SuspensionOrigin`/`DisputeOrigin`/
   `SlashAppealOrigin`/`FeeGovernanceOrigin`; the governance execution path can. After Stage C, the
   same holds for the migrated `StatusOrigin` edges. This is the test that proves the decentralization
   is structural, not operational discipline.
4. **Sudo key migration (criterion 3/4).** After Stage D, `set_code` is governance-only; the
   independent emergency key can still satisfy `PauseOrigin`; `set_key` is governance-reachable.
5. **Key rotation (criterion 1).** Provider chain-key rotation via the old-key link preserves bond,
   status, and `ProviderByKey`; validator rotation preserves stake, unbonding position, and
   `ActiveValidatorSet` order (in-place replacement, not reshuffle); Agent-key rotation is verified
   by signature and rejects a wrong signature, a stale nonce, and an expired deadline; a
   double-rotation race is rejected (atomic old→new).
6. **No escrow (criterion 1, ADR-012 §4 / ADR-043 §8).** Key loss without a prior rotation is
   unrecoverable — tested as a documented non-recovery, never as a backdoor.
7. **Provider lifecycle split (Decision §3).** The CP can complete `register_provider_for` +
   `Verified` (transitionally) but **cannot** sudo-wrap `Active`; `activate()` is self-service,
   bond-gated, and succeeds/fails on the ADR-036 §1 precondition exactly; the punitive edges require
   governance.
8. **Proposal anti-spam (owner directive, 2026-12-08).** A non-validator cannot propose; a validator
   is rejected once it holds `MaxActiveProposalsPerValidator` simultaneously-active proposals; a
   proposal that expires or executes frees its slot.
9. **Audit trail (criterion 6).** Every proposal, vote, approval, execution, and expiry emits an
   event; the read-only dashboard can render the governance history; no event carries personal data.
10. **Key-algorithm prohibition (ADR-048).** No governance or rotation path accepts a NIST-curve key;
    on-chain validator/governance keys are sr25519/Ed25519.
11. **v4.0 peer-auth note (the ADR-043 §5 / ADR-012 §5 Stage 2 prerequisite).** No component in this
    ADR's design re-introduces a Control-Plane-issued allowlist as the *only* trust basis for a
    peer: the Agent-key rotation path and the on-chain key registries are Control-Plane-independent,
    so ADR-020's future mesh peer authentication (ADR-043 §3's transport-security row, K4/K8) can
    consume them. (This is a forward-compatibility constraint, not a Stage 2 implementation.)

## Out of scope

- **#34 multi-Control-Plane** (ADR-017) — explicitly decoupled: this ADR's governance does not
  require multiple Control Planes; under ADR-043 the CP is an optional Portal, and the CP bridge
  remains a *relayer*, not the authority.
- **DHT/#56, TEE/#60-61, distributed attestation #61** — ADR-022's gate; ADR-012 §2's
  operator-collusion gap stays open, named in Threat model §1 (and ADR-047 Amendment 1's
  self-dealing residual is the same shape on the reward side).
- **Stake delegation** (Decision §6) — owner-confirmed separate follow-up ADR.
- **Splitting the provider chain `AccountId` from the Agent identity key** — owner-resolved on
  2026-12-08: keep them the same key (Status table; ADR-044's Out of scope defers it to a future
  ADR if ever wanted).
- **Multi-authority production chain operation** — policy settled (Decision §4), operation is a
  deployment-stage concern, not a runtime mechanism here.
- **VRF committee entropy** — addressed by ADR-047 §2's round-seed design, not re-opened here.
- **Two-speed governance timelock** — owner-deferred to a later amendment (Status table).
- **Any change to the frozen component boundaries beyond ADR-044's §2 scope** — the Agent's chain
  access is ADR-044's, bounded to finalized reads and listed provider-signed extrinsics; this ADR
  grants no new Agent chain access.
- **Jurisdiction mapping** — a documentation concern, named in Decision §9, not a runtime design.

## Consequences

- A new pallet, `pallet-governance`, at the next free runtime index. **Index-collision note**:
  ADR-038 (accepted) proposes index 19 for `pallet-scheduling`
  (`docs/adr/038-on-chain-workload-orchestration.md:200-201`), which PR #250 (slice 1b) now
  implements; whichever lands first takes 19, the other takes the next integer. Named so the
  collision is not discovered at implementation time.
- Every migrated origin (`StatusOrigin` split, `SuspensionOrigin`, `DisputeOrigin`,
  `FeeGovernanceOrigin`, `SlashAppealOrigin`, `SchedulingModeOrigin`) becomes a runtime-upgrade
  change requiring a `spec_version` bump — the repo's established convention
  (`blockchain/runtime/src/lib.rs:22-40`).
- New `rotate_key`/link mechanisms on `pallet-provider-registry` and `pallet-network-validator`, a
  new `rotate_provider_key` (signature-authorized), and a `KeyRotation` storage item — a real, if
  narrow, change to two already-shipped pallets; every existing call keeps its exact signature.
- The sudo key migrates off the Control Plane bridge to an independent emergency key — a
  genesis/operational change (`deployments/`), not only a runtime one; the bridge account stops
  being the root.
- `control-plane/internal/blockchainbridge/registrar.go`'s `EnsureActive` is reworked (Decision §3):
  the CP keeps `register_provider_for` + `Verified` (transitionally) and stops sudo-wrapping the
  rest; `EnsureLeaseActive`/`EnsureLeaseCompleted`'s sudo-wrapped `update_lease_state` is unaffected
  here (lease orchestration moves per ADR-043 §3 / ADR-038 / ADR-045, not this ADR).
- **ADR-043 §6's Stage 1 exit criterion now has its referent**: "no `EnsureRoot` origin is held by
  the Control Plane outside ADR-041's bounded emergency set" — this ADR defines that set (Decision
  §7). Accepting this ADR is what makes ADR-043's Stage 1 exit criterion statable.
- **ADR-047 Amendment 1's residual is closed**: migrating `DisputeOrigin` to governance removes the
  "rewards on disputed leases wait on root adjudication" gap (§2).
- **ADR-044's deferred `activate()` is enabled**: ADR-044's Out of scope notes the Agent can submit
  provider self-registration/activation *"once both ADRs are accepted"* — this ADR's acceptance is
  the other half.
- `AGENTS.md`'s governance trust model changes: `EnsureRoot` is no longer the everyday authority for
  adjudication or provider lifecycle — it is the bounded emergency path only. The frozen
  architecture is untouched; this is the door ADR-012 §6's ADR-023 row always named, and ADR-043
  §3's Governance row gates on it.
- The v4.0 Stage 2 prerequisite (peer auth without a CP allowlist, ADR-020's narrowed mesh gate)
  now has an identity substrate to build on; ADR-020's future document consumes Decision §4 rather
  than inventing a parallel model.

## Open questions for the accepting reviewer

All six were settled by the owner on 2026-12-08 (PR #219 comment, recorded in Status). They are
retained here, resolved, for the audit trail:

- ~~**Is two-thirds the right governance threshold**...~~ **Resolved: two-thirds**, one timelock
  (`VotingPeriod = 1,800`, `ExecutionDelay = 14,400`); a two-speed lane is a later amendment.
- ~~**Should stake delegation be pulled forward**...~~ **Resolved: separate follow-up ADR**, as §6
  proposes.
- ~~**Is the on-chain old→new link the right rotation mechanism**...~~ **Resolved: on-chain old→new
  link**, as §4 proposes.
- ~~**Should the provider chain `AccountId` and the Agent identity key be separated**...~~
  **Resolved: keep them the same key** — ADR-044 has the Agent sign `confirm_deployed_by_provider`
  with its identity key as the provider account; separating them needs its own ADR.
- ~~**Is `RewardOrigin` correctly kept as a CP-relayed operational path**...~~ **Resolved: superseded
  by ADR-047** — `RewardOrigin` is removed (§2).
- ~~**Are `VotingPeriod = 1,800` / `ExecutionDelay = 14,400` the right numbers**...~~ **Resolved:
  those numbers, one timelock**; two-speed deferred.

- ~~**Per-validator proposal bound vs. refundable deposit**...~~ **Resolved (owner, 2026-12-08, «
  Keep the cap of 4 »): the per-validator bound**, `MaxActiveProposalsPerValidator = 4`, as
  Decision §1 proposes. No proposal deposit; the `HoldReason` deposit (ADR-046 §3) stays the named
  fallback only if the bound proves insufficient, which would need an amendment.

## Verification

Checked against source before writing, every file named below read in full unless noted. This
revision rebased on `main` (which merged ADR-043 through ADR-048 after the original draft) and
re-verified every runtime line number against the rebased tree. `AGENTS.md` (permanent
prohibitions, frozen architecture, ADR-gate framing, Security/NIST-curve rule, in full); `docs/adr/
012-decentralization-roadmap-and-trust-boundaries.md` (full file — §2 trust/threat table including
the Governance row at `:73` and the two cross-cutting threats at `:75-84`, §4's rotation rule at
`:154-160`, §5's Stage 1/Stage 2 prerequisite at `:174-184`, §6's exact "ADR-023... Unblocks #36"
row at `:214` and both renumbering-policy "Consequences" entries, §7's rollback and governance
rules at `:241-250`); `gh issue view 36` and `gh pr view 219 --json comments` + `gh api
repos/flo2517/openinfra/issues/219/comments` (full text; the owner's 2026-12-08 decision comment,
every acceptance-criterion bullet and every alignment item cross-checked against a specific Decision
subsection above); `blockchain/runtime/src/lib.rs` (full origin/constant surface re-verified
post-rebase — `pallet_sudo` at `:177-178,338-339`, all thirteen `EnsureRoot` origins and the two
`EnsureActiveValidator` ones at `:399-784`, `MinValidatorStake`/`ValidatorMinQuorum`/
`ValidatorTargetCommitteeSize`/`MaxNetworkValidators`/`ValidatorDisputeWindow`/`ValidatorSlashAmount`/
`ProviderUnbondingPeriod`/`SlashAppealWindow`/`SlashConfidenceThresholdBps` at `:221-299`,
`MaxNominators = 0` at `:332`, the `spec_version`/`transaction_version` bump convention at
`:22-40`); `blockchain/pallets/network-validator/src/lib.rs` (full file, 1,119 lines —
`ActiveValidatorSet`/`Validators` at `:282-296`, the call surface at `:551-947`,
`join_active_set`/`leave_active_set`/`committee`/`is_active`/`slash_round_submitters` at
`:951-1108`, the `SuspensionOrigin` deferral comment at `:557-559`); `blockchain/pallets/
provider-registry/src/lib.rs` (full file, 624 lines — `ProviderStatus`/`Provider`/`valid_transition`
at `:203-219,533-545`, the call surface at `:331-602`, the three-way reserve-contamination guard at
`:15-28`); `blockchain/pallets/provider-slashing/src/lib.rs` (full file, 562 lines — the call
surface at `:359-532`, the `SlashAppealOrigin` MVP comment at `:197-200`); `blockchain/pallets/
resource-market/src/lib.rs` (lines 1-140 — self-service vs `AnnounceOrigin`-gated calls, the
delegation doc comment at `:39-46`); `control-plane/internal/blockchainbridge/registrar.go` (the
sudo-wrap constants at `:58-61`, `EnsureActive`'s full three-step sudo-wrapped onboarding at
`:393-457` including the `AccountId == public_key` finding at `:423-425`, the sudo-wrapped
`update_lease_state` at `:161,254`); `control-plane/internal/blockchainbridge/
networkvalidatorregistrar.go` (`SubmitSudo` for `resolve_dispute` at `:229-258`);
`control-plane/cmd/controlplane-admin/main.go` (the sudo-key-is-the-bridge-account findings at
`:19-33,293-304,343-358`); `control-plane/cmd/networkvalidator/main.go` (the validator signs with
its own key, never sudo-wrapped, at `:10-16`); `docs/adr/011-network-validator-protocol.md` (full
file — §1 identity/registration/selection, §4 threats, §5 aggregation/disputes/incentives);
`docs/adr/013-network-validator-daemon.md` (full file — §2 validator identity, §3 step 3's
CP-pushed allowlist that Stage 2 must replace); `docs/adr/014-wallet-based-dashboard-login.md`
(full file — §4 `wallet_accounts`); `docs/adr/018-slashing-and-economic-penalties.md` (Consequences
at `:116-133`, the explicit "Decentralizing this origin remains ADR-023's job" handoff at `:127`);
`docs/adr/027-mtls-pki-enrollment-rotation-revocation.md` (full file — §2's leaf/identity separation
reasoning at `:137-144`); `docs/adr/028-provider-agent-disconnected-mode.md` (full file — the
gate-check discipline); `docs/adr/029-metering-billing-escrow-settlement.md` (grepped for the
ADR-023 handoffs at `:328,410,630`); `docs/adr/036-provider-slashing-economics.md` (full file — §1
bonding, §6 appeals, Consequences at `:363-367`); `docs/adr/038-on-chain-workload-orchestration.md`
(full file — §2's proposed `pallet-scheduling` index 19 at `:200-201`, §8's `SchedulingModeOrigin =
EnsureRoot` at `:521-527`); `docs/adr/039-replicated-off-chain-data-plane.md` (full file — §3's
"who signs what" provider-key signing precedent at `:248-266`); **`docs/adr/
043-control-plane-optional-end-state.md`** (full file — §2's kill-test table K1-K9 at `:128-146`,
§3's role-destination table at `:148-168` naming ADR-041 for Governance/upgrades and citing ADR-041
§3's `activate()`, §5's gate reshaping at `:197-208`, §6's revised staging with the Stage 1 exit
criterion at `:209-215`, §7's transition rule, §8's honest gaps); **`docs/adr/
044-agent-chain-access-and-pull-dispatch.md`** (§2's read/write tables at `:125-149`, Out of scope
at `:290-298` deferring provider self-registration/activation and the key split to ADR-041);
**`docs/adr/045-tenant-identity-and-spec-delivery.md`** (§1's tenant-identity rule at `:63-81`);
**`docs/adr/046-transaction-fees-and-anti-spam.md`** (§3's `HoldReason` deposits at `:106-118`,
§4's per-account bound at `:120-126`); **`docs/adr/
047-validator-driven-challenges-and-derived-rewards.md`** (full file including Amendment 1 — §3's
`ChallengeOrigin` removal at `:105-113`, §4's `settle_provider_reward` and `RewardOrigin` removal at
`:114-135`, §7's rollout at `:150-158`, Amendment 1's rules and named residuals at `:224-294`);
**`docs/adr/048-no-nist-p256.md`** (Status and §1-§2 at `:1-40`); `gh pr view 250` (confirmed OPEN,
slice 1b, `SchedulingModeOrigin` present in its diff, `EnsureRoot`-wired); `deployments/` (grepped
for genesis sudo/endowment); `gh pr list --search "docs/adr"` and `git ls-tree`/`ls docs/adr/`
against fresh `origin/main` (confirming `049` is the next free integer after `048`, and no `040`/
`042` exists on `main`).

Refs #36. Related: #34 (multi-Control-Plane — explicitly decoupled, Out of scope), ADR-012 (§6 gate
table — this document is the ADR that gate names, arriving as `049` per the numbering note above;
§2's governance row and cross-cutting threats; §4's rotation rule implemented by Decision §4; §7's
rollback discipline followed by Decision §8), ADR-011 (the bonded-validator-set precedent Decision
§1 builds on, and the `UpdateOrigin`/`ProofOrigin` decentralization it already shipped), ADR-013
(the CP-pushed validator allowlist Stage 2 must replace — the v4.0 dependency), ADR-014 (the
off-chain tenant/user identity binding), ADR-018 (the validator-slashing precedent and the explicit
ADR-023 handoff), ADR-027 (the leaf/identity separation reasoning Decision §4 extends), ADR-029
(the escrow disputes and the ADR-023 handoff), ADR-036 (provider bonding, appeals, and the
single-key-governance handoff), ADR-038 (the `SchedulingModeOrigin` migration note and the
index-collision note), ADR-039 (the provider-key signing precedent Decision §3/§4 reuse), **ADR-043
(the end state this ADR's governance gate serves; §3 names ADR-041 for Governance/upgrades and
cites §3's `activate()`; §6's Stage 1 exit criterion references this ADR's bounded emergency set)**,
**ADR-044 (accepted; §2 scope lifted the Agent chain-access prohibition; its Out of scope defers
provider self-registration/activation and the key split to this ADR)**, **ADR-045 (accepted; §1
settles tenant on-chain identity, which Decision §4 builds on)**, **ADR-046 (accepted; §3's
`HoldReason` deposits and §4's per-account bound ground Decision §1's anti-spam choice)**, **ADR-047
+ Amendment 1 (accepted; §3/§4 remove `ChallengeOrigin`/`RewardOrigin`, and Amendment 1's named
`DisputeOrigin` residual is closed by Decision §2)**, **ADR-048 (accepted; the NIST-curve
prohibition Decision §4 applies to every governance and rotation key)**.

## Amendment 1: stage A implementation choices (issue #333)

Status: **accepted by the repository owner, 2026-12-19** (« Ok » to the 14,400-block `ExecutionWindow` amendment, relayed in the project thread), with PR #393. Decision §1 leaves "exact
storage layout" to the implementation and fixes only `VotingPeriod`, `ExecutionDelay`, the two-thirds
threshold and `MaxActiveProposalsPerValidator`. Writing `pallet-governance` forced four choices the ADR
does not name. They do not change any owner-settled value.

1. **`ExecutionWindow = 14,400` blocks (~1 day).** An approval is executable from
   `approved_at + ExecutionDelay` until `ExecutionDelay + ExecutionWindow` after approval; past that
   the proposal can only `expire`. Without a bound, an approval would be a standing licence: it could
   be executed at any later block under circumstances nobody voted on, and it would pin its proposer's
   `MaxActiveProposalsPerValidator` slot forever. The value reuses the repo's "~1 day" convention
   (`ValidatorUnbondingPeriod`, `SlashAppealWindow`). It is a runtime constant, not a `Config` knob
   to tune per deployment.
2. **The threshold is re-checked at execution.** Approvals count only from validators still active, and
   the denominator is the current `ActiveValidatorSet` size, both at vote time and again at `execute`.
   A validator removed during the timelock stops counting; a set that grew can make a stale approval
   fall short (`ThresholdNoLongerMet`).
3. **The proposal stores the SCALE-encoded call** (bounded by `MaxCallSize`, 4,096 bytes in stage A),
   so voters read exactly what they approve, and events carry only its hash. `set_code` (stage D)
   exceeds that bound and needs its own preimage mechanism, designed with that stage.
4. **`propose` does not auto-vote**, and votes are final (one per validator).

Stage A stays inert: executed calls carry `GovernanceOrigin::Governance`, which no runtime origin
accepts yet (§8).

## Amendment 2: stage D, governance-only upgrades and sudo-key rotation (issue #336)

Status: **accepted by Florian, 2026-12-19.** Decision §7 requires that `set_code` and the sudo key's own
rotation run **only** through a governance proposal. `Root` is reachable by both the sudo key and
governance, so the requirement cannot be expressed in the target call's origin check; this amendment
records how stage D enforces it.

1. **The sudo key is refused the governance-only calls.** `pallet-sudo`'s call type is a
   SCALE-identical newtype (`SudoCall`) that refuses `System::set_code`, `set_code_without_checks`,
   `authorize_upgrade`, `authorize_upgrade_without_checks` and `Sudo::set_key` at dispatch; the base
   call filter refuses a direct `Sudo::set_key`. The Control Plane bridge's `Sudo::sudo(call)`
   encoding is unchanged and every other sudo-wrapped call keeps working. The sudo key keeps
   `Sudo::remove_key` (it can only give its own power up).
2. **Upgrades are authorised by hash.** A runtime blob is far larger than a proposal may carry
   (`MaxCallSize`), so a proposal carries `System::authorize_upgrade{code_hash}` (or the
   `_without_checks` variant) and the permissionless `System::apply_authorized_upgrade(code)` then
   applies exactly that code (the SDK's preimage-free pattern). `ExecutionDelay` is the timelock
   between approval and authorisation; the application is open to anyone.
3. **`pallet-governance::Config::RootCalls`** names the calls an executed proposal dispatches as
   `Root` (bypassing the call filter, as `pallet-sudo` does): exactly `authorize_upgrade`,
   `authorize_upgrade_without_checks` and `Sudo::set_key`. Matching is exact: a call that merely
   wraps a listed call runs with the governance origin and fails. `Event::Executed` carries `as_root`
   as the audit trail.

**Not in this stage D part 1, and why.** (a) *Moving the sudo key off the Control Plane bridge* to an
independent emergency key: the bridge still needs `Root` for the transitional convenience origins
until #337 and the Agent's own `activate()` (#401) land; moving the key first would break
onboarding. Governance can already rotate the key (item 3), so the move is an operational step once
those two are done. (b) *On-chain key rotation for providers and validators* (Decision §4): a
separate design (a link from the old account to the new, with authority resolution in every pallet
that keys records by `AccountId`) that deserves its own change and tests.

### Implementation note: provider self-activation (issue #401)

The Verified to Active edge is now the provider's own `activate()` (provider-registry call_index 7),
submitted by the Agent through its existing signer once the provider is Verified and its finalized bond
reaches `MinProviderStake` (`agent-chain/src/activate.rs`: a pure decision, one submission, a bounded
wait for Active in verified finalized state, a 30 s loop in `verify` and `pull` modes, and a step in the
join flow). `Registrar.EnsureActive` still submits the transitional registration and verification, then
returns `ErrActivationSelfService` (or `ErrActivationBondRequired` while the bond is missing); it never
submits `set_status(Active)`. The Control Plane therefore cannot make a provider Active on its own, which
unblocks removing `EnsureRoot` from `StatusOrigin` and `AdjudicationOrigin` (issue #337). No runtime
change: spec 23 and transaction 13 stay.

### Implementation note: transitional root origins, slice 1 (issue #337)

`pallet-resource-market` loses `announce_offer_for`, `remove_offer_for` and `declare_offer_attributes_for`
(call_index 2, 3 and 5, retired and never reused) together with `AnnounceOrigin`; the runtime moves to spec 24
and transaction 14 because calls were removed. The Agent publishes its own offer with the existing signed calls
(`agent-chain/src/offer.rs`: `announce_offer` when the offer is absent or its capacity differs, then
`declare_offer_attributes` for zone and VM capability, one step per 60 s tick, only once the provider is Active).
The Control Plane's `resourcemarket` reconciler and the bridge's `AnnounceOfferFor` and `RemoveOfferFor` are
deleted; the bridge keeps only the finalized offer read.

Consequences, answered. (1) *Withdrawal.* An offer alone carries no scheduling power: on-chain scoring re-checks
Active status (`pallet-scheduling::score_candidate`), and `SchedulableProviders` is recomputed on every status change
including suspension and a slash (test `a_standing_offer_alone_never_makes_a_provider_schedulable`). So a suspended
or slashed provider with a standing offer is never chosen and drops out of the mirror. Liveness ("is the Agent
reachable now") was never a consensus fact (ADR-038 §1); the old reconciler's offline withdrawal was a Control Plane
approximation, and an unreachable provider's lease is handled by the existing unconfirmed-deploy path. `remove_offer`
stays an operator decision, like releasing a bond (`agent-cli pause`, ADR-044 Amendment 7). (2) *`chain_mode: off`.* The default scheduler (off-chain ranking
from Postgres and Redis heartbeats) never reads offers, and `OnChainSchedulingEnabled` is false by default, so
default and dev deployments keep their place in the market. Only on-chain scheduling reads offers, so the Agent also
publishes its offer once at the end of `join` (best effort, any `chain_mode`), and the daemon loop keeps it in sync in
`verify` and `pull` modes. `RegistrationOrigin` (slice 2, below) and `LeaseOrigin` (slice 3, which needs a signed path for
Created to Active, Expired and Disputed first) remain.

### Implementation note: transitional root origins, slice 2 (issue #337)

`RegistrationOrigin` and `register_provider_for` (call_index 2, retired and never reused) are removed; runtime
spec 25 / transaction 15, the five version locations moved together. A provider now registers itself with the
existing signed `register_provider(public_key)` (call_index 0), through the new `agent-chain::register` module
(`register_once`, the same submitter as the bond and the activation) and the `agent-cli register` one-shot.
The Control Plane's `EnsureActive` no longer submits any registration: for a provider with no finalized
record it submits nothing and returns `ErrRegistrationSelfService` (a FailedPrecondition whose message names
"own register_provider"), the Agent's join loop answers it by registering and retrying, and the next attempt
attests `Registered -> Verified` as before. The join's three self-service waits (register, bond, activate) are
mutually exclusive by message and covered by a test. Registration alone grants nothing: the provider still needs
the Control Plane's Verified attestation, a bond of at least `MinStake`, and its own `activate`.

What this does not change: the signed `register_provider` has always accepted an arbitrary `public_key`, and it
is now the only way in, so an account could register a key that is not its own and make that key's real owner
fail with `PublicKeyAlreadyRegistered`. The Verified attestation is what binds an account to its identity (the
Control Plane only verifies a provider whose join signature proves the key), so a squatted key never becomes
schedulable, but it can block a join. Binding the registered key to the signer on chain needs a Config bound on
the account type and is left to the slice that moves the attestation off the sudo key. The dev stack's bootstrap
(`make dev-up`) and the E2E suites register through the join (operator-node source, funded account), and
`make dev-up` runs `agent-cli register` before `agent-cli bond`.

### Amendment to the #401 note: a rollback fallback for Agents without a chain source

The first version of #401 made the Agent's own `activate()` the only activation path. The default dev stack's
Agent runs `chain_mode: off` (no chain source), so it could never activate and joins looped on the self-activation
precondition. The runtime still carries the root arm on `StatusOrigin` for this edge (ADR-049 §8's rollback
release), so the bridge keeps a named, opt-in convenience: `CONTROL_PLANE_ACTIVATE_ON_BEHALF=true` makes
`EnsureActive` also submit `set_status(Active)` for a Verified, bonded provider, with a loud log line. It is off
by default and set only in the dev compose stack; the bond gate is unchanged (an unbonded provider is still refused).
It dies by itself when `StatusOrigin` drops its root arm (the extrinsic is then refused), which is the end state
this ADR keeps as the goal: every production Agent has a chain source and activates itself.

## Amendment 3: provider verification by governance, and the end of `StatusOrigin` (Accepted, 2026-12-21)

Status: **accepted by Florian, 2026-12-21** (« ok » to the three recommendations of issue #337's
decision round, then « ok alors go »). The runtime and Control Plane change is its own code PR,
tracked in #337; no code ships with this amendment. It supersedes the first bullet of Decision §3
and the `StatusOrigin` and `LeaseOrigin` rows of §2.

### What changes

Decision §3 kept `Registered → Verified` "CP-delegated, transitionally" on `StatusOrigin`, and the
#401 amendment kept a root arm on `Verified → Active` as a rollback fallback. Both leave the
Control Plane's sudo key in the provider lifecycle, which ADR-043 §3 (kill test K1) and the
objective of a network without a privileged operator contradict. After this amendment:

1. **`Registered → Verified` is a governance act.** A provider's verification is
   `set_status(provider, Verified)` run by an executed governance proposal (§1): proposed by an
   active validator, approved by two thirds of the `ActiveValidatorSet`, executed after
   `ExecutionDelay`. A new `Config::VerificationOrigin` carries it. It is `GovernanceOrRoot` for
   one release (§8's rollback rule) and governance-only after that.
2. **`StatusOrigin` is removed.** The `Verified → Active` arm is deleted: the provider's own
   `activate()` (bond-gated, #401) is the only way to `Active`. Every other edge keeps
   `AdjudicationOrigin` (§3's third bullet). `valid_transition` is unchanged.
3. **The Control Plane signs no `Sudo::sudo` call any more.** The bridge keeps its ordinary
   signed submissions (for example `create_lease` as a custodial tenant's `consumer`). The
   `CONTROL_PLANE_ACTIVATE_ON_BEHALF` fallback of the #401 amendment is deleted with the arm that
   made it work: the extrinsic it submitted is refused from then on, which is the end state that
   amendment named.
4. **The sudo key leaves the bridge.** Once the runtime change of this amendment, the
   `RegistrationOrigin` removal (slice 2) and the lease change (ADR-045 Amendment 2) have landed,
   the reason Amendment 2's item (a) gave for keeping the key on the bridge is gone, and governance
   rotates it to the independent emergency key (Amendment 2, item 3). That rotation is an
   operational step, not a runtime change. The emergency key keeps `Root` for the bounded
   emergency set (§2) and for the one-release rollback arms; it is held by no Portal.

### What "Verified" means once governance owns it

`Verified` attests that the provider's identity ceremony was satisfied. The ceremony itself
(`BeginJoin`/`CompleteJoin`: the provider proves control of its Ed25519 key by signing a
challenge) stays an off-chain act at a Portal, and any Portal can run it (the multi-portal design of ADR-064, proposed in #416). What changes is
who may turn the result into a chain fact: not the Portal, but the validator quorum. A voting
validator checks the Portal's published ceremony record (the signed challenge is verifiable by
anyone), that the account is `Registered`, and that it holds the bond it will need to activate. The
proposal carries only the `set_status` call, as Amendment 1 item 3 requires, so the evidence stays
off-chain for now; binding it on-chain is the job of the attestation step below.

`Verified` alone grants no scheduling power: the provider must still bond and call `activate()`
(§3), so the stake at risk, not the vote, is what stands behind a provider's work. A captured
quorum can therefore verify sybils but not make them schedulable for free, and it is the same
two-thirds collusion Threat model §1 already states.

### Consequences, answered

- **Throughput and latency.** Each admission costs a proposal, a vote and the timelock: at least
  `VotingPeriod` plus `ExecutionDelay` (about a day), and at most
  `MaxActiveProposalsPerValidator = 4` verification proposals in flight per validator. The owner
  deferred a two-speed lane to a later amendment (Status table, « Threshold »); this amendment
  does not reopen that. The pallet has no batching, so one proposal verifies one provider.
- **Censorship.** A provider cannot verify itself, and validators may decline to verify it. The
  mitigation is the one §1 gives for every governed act: any validator may propose, votes are
  public and attributable, and the validator set is open and bonded. A provider refused by a
  majority has no remedy inside the MVP; the attestation step below is meant to lower that bar.
- **Kill test K1 (ADR-043).** A provider joins "using only its own key and a chain node" plus the
  validators' verification, which are not a Control Plane. The runner for K1 starts with no Control
  Plane and drives propose, vote and execute from the validator keys.
- **The local development stack.** `make dev-up` and the E2E suites must verify the provider they
  create, and a one-day timelock cannot run in a suite. See the open question.
- **Join sequence.** Agent registers (slice 2) and bonds, the Portal records the ceremony, a
  validator proposes `Verified`, the validators vote, anyone executes after the timelock, the Agent
  sees `Verified` in finalized state and activates itself. The Portal's role shrinks to the
  ceremony record and to waiting on finalized status.

### The next step: attestation by validators

Per-provider proposals are the bridge, not the destination. The step after this amendment replaces
the proposal with an **attestation**: each active validator submits a signed, bonded statement
about the provider's identity ceremony, and a threshold of distinct active validators inside a
window makes the provider `Verified` with no proposal and no timelock. It is a new `EnsureOrigin`
behind the same `VerificationOrigin` slot, so the runtime's call sites do not change again. Its
design (what is attested, the window, the slashing of a false attestation, how the evidence is
bound on-chain) is its own amendment and is not decided here.

### Effect on the rest of this ADR

- **§2.** The `StatusOrigin` row reads: *split, with `Registered → Verified` on `VerificationOrigin`
  (governance), `Verified → Active` self-service only, and the other edges on `AdjudicationOrigin`.*
  The `LeaseOrigin` row reads: *removed by ADR-045 Amendment 2; its `Disputed → Completed` exit
  uses the same governance origin as `DisputeOrigin`.*
- **§3.** The first bullet ("`Registered → Verified` stays CP-delegated, transitionally") is
  replaced by item 1 above. The closing sentence ("the CP keeps the `register_provider_for` +
  `Verified` steps") no longer holds; `register_provider_for` was retired by slice 2.
- **Amendment 2, item (a).** The condition it gave for moving the sudo key is met by this
  amendment's item 4.

### Tests required (additions)

1. `set_status(Verified)` by root on a `Registered` provider succeeds during the rollback release
   and is refused after `VerificationOrigin` becomes governance-only; by a signed account: refused.
2. The same call through a governance proposal (two thirds, timelock respected) succeeds; before
   the timelock: `TimelockActive`.
3. `set_status(Active)` from `Verified`, by root or by governance: refused (only `activate()`
   makes a provider `Active`); `StatusOrigin` no longer appears in
   `blockchain/runtime/src/lib.rs`.
4. A `Verified` provider with no bond cannot `activate()` (unchanged); a verified-and-bonded
   provider activates itself.
5. The Control Plane's bridge test asserts it submits no `Sudo` extrinsic on any join path, and
   the join flow of suite 60 verifies the provider through a governance proposal.
6. A provider whose proposal is rejected or expired stays `Registered` and can be proposed again.

### Open question for the repository owner

1. **How the dev stack and E2E suites verify a provider in seconds, not a day.** The governance
   periods are runtime constants (`GovernanceVotingPeriod`, `GovernanceExecutionDelay`), not
   chain-spec values. **Recommended answer:** a `fast-governance` Cargo feature that shortens both
   to a few blocks, built only for the local testnet image (`deployments/local`); the default and
   release builds never enable it, a runtime test pins the default constants, and a dev bootstrap
   step submits the proposal and votes with the genesis-seeded dev validators. The alternative,
   keeping a root arm on `Registered → Verified` for the dev chain only, keeps a sudo key on the
   bridge and so postpones item 4. The first runtime change follows the recommended answer unless
   the owner picks the alternative.

## Note: the windows are durations, counted at 3 s a block (2026-12-21)

The owner approved this ADR's windows as durations, but the block counts above assume 6 s blocks
and the runtime produces one every 3 s. The owner chose to keep 3 s slots and double the counts:
`VotingPeriod` is 3,600 blocks (~3 hours), `ExecutionDelay` and `ExecutionWindow` are 28,800 blocks
(~1 day). The runtime derives them, and the other day and 30-minute windows (bond unbonding, slash
appeal, escrow refund and dispute, validator dispute), from `BLOCK_TIME_MS`; a runtime test checks
the durations. Block counts quoted elsewhere in earlier ADRs are the former 6 s figures.

## Amendment 4: governance admits its validators (Accepted, 2026-12-21)

The owner chose this rule on 2026-12-21. It refines §1 and §5: the governance body is still drawn
from the bonded validator set, but bonding alone no longer gives a vote.

### 1. Admission

- A validator takes part in governance once it is **admitted**. `Governance::Members` holds, per
  account, the first proposal id it may vote on. An admission counts only while the account is an
  active validator.
- `admit_validator(validator)` (`call_index` 4) admits an active validator. Its origin is the
  governance origin alone, so it runs as an executed proposal of the sitting validators. Neither
  `Root` nor a signed account can call it.
- A new member votes only on proposals created after its admission.
- Asking to exit (`request_exit`) ends the admission. A suspension does not.
- `remove_member(validator)` (`call_index` 5), also governance only, ends the admission of a member
  that is not active. It is refused while that member still counts in the electorate (§2).
- At most `MaxVotes` members are held.

### 2. The electorate of a proposal

A proposal's voters are the active validators admitted before it was created. Its electorate is
those voters and, **while they are fewer than `MinActiveValidators` (3), the suspended validators
admitted before it as well**. A suspended validator has no vote and cannot propose, and the votes it
cast on open proposals stop counting.

The two-thirds threshold and the floor of 3 apply to the electorate, at each vote and again at
`execute`. When the voters are fewer than two thirds of the electorate, governance is **halted**
(`Halted`): nothing can be proposed, voted or executed. So while fewer than 3 can vote, a suspension
never lowers the number of approvals needed.

With three members and one suspended, the other two agreeing still pass proposals, including
admitting a replacement; once three are active the suspended one no longer counts and can be
removed. Proposals made before the replacement was admitted then fall below the floor and have to be
made again. With two of three suspended, governance halts.

The owner accepted this rule on 2026-12-22. It changes how §1's floor counts: two active validators
and one suspended one are enough, where §1 required three active. The known limit: with two of three
suspended, everything governance does stops.

Elsewhere in this ADR, "two thirds of `ActiveValidatorSet`" now reads as two thirds of the
proposal's electorate. Committee work (challenges, evidence, rounds) is unchanged and needs no
admission.

### 3. Bootstrap and existing chains

- **Genesis** names the first members (`governance.members`). The public testnet chain spec takes
  them from `OPENINFRA_PUBLIC_TESTNET_GOVERNANCE_MEMBERS_FILE` and refuses fewer than three.
- **The dev and E2E stacks** get the list from `generate-dev-certs.sh`, which writes the three dev
  validator accounts to the file the node reads (`OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE`). The
  three still register as validators through the bootstrap script. A stack created before this
  change needs `make dev-clean`.
- **A running chain** admits, at the upgrade, the validators that are active then.

### 4. Leaving and suspension

- `request_exit` is refused (`ValidatorRequired`) when it would leave fewer than
  `MinActiveValidators` admitted, active validators, or when the caller is a suspended member that
  still counts. A validator that is not admitted leaves freely.
- `suspend` and slashing are never refused for governance's sake: a validator that must be stopped
  is stopped. A suspended validator can submit no evidence, close and dispute no round, and neither
  propose nor vote.
- Lost keys and operators who stop voting are not suspensions. If more than a third of the
  electorate cannot vote, governance cannot recover by itself (Amendment 5).

### Consequences

- The sitting members decide who joins them. On a chain without a sudo key, a halted governance
  cannot reinstate anyone. The operating rule (owner, 2026-12-22) is at least six members, each
  with a backed-up copy of its key. Genesis and the chain specification still enforce three.
- With exactly three active admitted validators, none of them can exit before a fourth is admitted.
- A suspension is itself a proposal, so stopping a validator takes the vote and the timelock.
- Admission does not change who may hold one of the `MaxValidators` seats.

### Addendum: a proposal does not outlive the runtime it was made for (Accepted 2026-12-23, decided by the coordinator under Florian's delegation)

A proposal stores the bytes of its call, and their meaning belongs to the runtime they were written
for.

- The upgrade records the last block of the old runtime (`Governance::RuntimeSince`). A proposal made
  up to that block can no longer be voted or executed (`RuntimeChanged`), approved or not. Anyone can remove it at once with
  `expire`, which frees its proposer's slot.
- **What was approved has to be proposed, voted and delayed again** if it is still wanted.
- **An emergency recovery is not blocked.** Its proposal only authorizes the hash of the new code,
  and that authorization is kept by `frame_system`, not by the proposal. Applying the code needs no
  proposal. Validators can propose again from the first block of the new runtime.
- Limit: a ruling or a suspension still waiting for its delay when an upgrade lands is lost too, and
  a dispute can then run out before a new vote ends. Anyone may apply an upgrade once its hash is
  authorized, so the rule is on the vote: validators do not execute an upgrade authorization while a
  ruling or a suspension is open, except in an emergency.

Tests required: a proposal voted before an upgrade cannot be executed after it, one still open
cannot be voted, both can be removed at once, and a new one passes; an authorized upgrade can still be
applied after an unrelated proposal went stale.

## Amendment 5: offline recovery keys (principle accepted, design proposed)

The owner accepted the principle on 2026-12-22: before the chain carries real value, a set of offline
recovery keys can admit new members, and do nothing else, after a public delay of 7 days. The design
below is **proposed**. Nothing is implemented.

### Problem

Amendment 4 leaves one dead end. When more than a third of the electorate cannot vote, no proposal
can pass, so no proposal can admit a replacement, and without a sudo key there is no other way in.

### Proposed design

- **Keys.** Genesis names the recovery public keys and a threshold, proposed as 3 of 5. They are held
  offline, by different people, and are not validator keys. They hold no funds and pass no other
  origin check. A running chain receives them through a governance upgrade, so it needs a working
  governance at that moment.
- **Request.** `propose_recovery(validators, signatures)` can be submitted by any account, which pays
  the fee. It needs at least the threshold of distinct recovery signatures over a domain tag, the
  genesis hash, a recovery nonce and the sorted list of validators, so a request is signed offline and
  cannot be replayed on this chain or another.
- **Delay.** One request can be pending. It is announced in an event and waits `7 * DAYS`.
- **Effect.** After the delay, anyone may call `execute_recovery()` within an execution window. It
  admits the listed accounts that are then active validators, exactly as `admit_validator` does, up
  to `MaxVotes`. It can do nothing else: no removal, no suspension, no change of thresholds, no other
  call.

Recovered members vote only on proposals created afterwards. If `L` of `N` admitted members cannot
vote, the request must list at least `3L - N` new ones (three for two lost out of three, three for
three lost out of six). Governance can then suspend and remove the members who are gone.

A replacement registers and bonds like any validator, which needs no governance vote. It does need a
free seat among the `MaxValidators`.

### Still to decide

The accepted principle does not cover these. Each has a recommendation.

1. **Cancelling a pending request.** Recommended: an ordinary proposal can cancel it. A governance
   that still works can then refuse a request it did not ask for, for instance after recovery keys
   are stolen. A halted governance cannot vote, so it cannot block the case recovery exists for.
   Without this, whoever holds the threshold of recovery keys can add members after 7 days.
2. **Replacing the recovery keys.** Recommended: an ordinary proposal can replace the whole set.
3. **The threshold.** Recommended: 3 of 5, which tolerates two lost recovery keys.

### Condition

This must be implemented and rehearsed on a test network before the chain carries real value. It is
not needed for a test network, which can be restarted from genesis.

## Implementation note: the sudo key is held to the emergency set (§7)

`pallet-sudo` now dispatches only the calls of the bounded emergency set, today
`Escrow::set_paused`. Amendment 2 item 1 refused a named list and let every other call through; this is
an allow-list, so a call added to any pallet is refused until it is classified as an emergency action
here. `Sudo::remove_key` stays a direct call. `Grandpa::note_stalled` is not in the set.

## Implementation note: the Root arm is removed (§8)

The eight migrated gates (`VerificationOrigin`, `AdjudicationOrigin`, `SchedulingModeOrigin`,
`DisputeResolutionOrigin`, `SuspensionOrigin`, `DisputeOrigin`, `FeeGovernanceOrigin`,
`SlashAppealOrigin`) accept the governance origin alone. A lost quorum is no longer repaired by the
sudo key: Amendments 4 and 5 are the answer to it. `PauseOrigin` stays Root.

## Implementation note: a stopped finality is not repaired by `Root`

`Grandpa::note_stalled` only records a request that `pallet-session` acts on at its next session. This
runtime has no session pallet, so the call changes nothing and belongs on neither list. Block
production does not slow down when finality stops, so governance keeps working on unfinalized blocks:
bring the missing authorities back, or, if they are gone, have governance authorise a runtime upgrade
whose migration forces a new authority set (`Grandpa::schedule_change` with a forced change). Tools
that wait for finalized state cannot drive that proposal; it has to be submitted and followed on the
best chain. No such migration is written or tested.

## Implementation note: the pause is also a governance act

A chain with no sudo key (the public testnet spec) would otherwise have no way to pause. Governance
runs `Escrow::set_paused` as `Root`, for the pause and for the lift, with the usual vote and timelock:
slow, but possible, and it can lift a pause left by a lost key. Lifting a pause restarts every escrow
deadline, so whoever holds the sudo key can keep payments, refunds and disputes waiting by toggling it,
until governance replaces the key. Guard that key accordingly.

The members admitted by the upgrade are the validators active at that block. One suspended at that
block is not a member after it is reinstated, and has to be admitted.

`controlplane-admin` decides that a chain is a development chain from the name the node reports, which
a node can choose. It is a development tool: never give it the keys of real validators.

## Amendment 6: the identity stays, the signing key rotates (Accepted, 2026-12-22)

Status: **accepted by the coordinator under Florian's delegation** (technical). It replaces the sentence
of Decision §4 by which a validator's record, stake and set entry move to the new account. The text
was read for security before the code was written.

### The rule

An identity is the account that first held the role. Every record stays keyed by it, for providers,
validators and tenants alike, so a rotation migrates nothing: bond, stake, unbonding position, place in
`ActiveValidatorSet`, reputation, leases, escrow, disputes and governance membership are where they
were. There is no multi-map move that can be left incomplete.

### Shape

- A new `pallet-keys`, at reserved pallet index 27, holds the present key of each identity that has
  rotated, the reverse map, the retired keys, a rotation counter and the key history.
- `act_as(identity, call)`, signed by the present key, dispatches `call` as the identity, with an
  ordinary signed origin that carries the base call filter, in the Normal class. It refuses `act_as`
  and `sudo` inside it. It fails when the inner call fails, returning that call's error, and emits
  `ActedAs { identity, key }` when it succeeds.
- `rotate` and `rotate_by_signature` (submitted by anyone, carrying a signature) move an identity to a
  new key. Both need the new key's own signature over the genesis hash, the identity, the present key,
  the new key, the counter and a bounded deadline, under a domain tag of its own. Signatures are
  sr25519 or Ed25519.
- There is no delay and no cancel. With one key, a cancel would be a veto for whoever holds a stolen one.

### Which key authorizes a rotation

The acting key, and no other: the identity's own key until its first rotation, its present key after.
The key that signs statements (`Provider.public_key`) is never enough by itself.

- `register_provider` refuses a `public_key` that is not the key the signer acts with: its own account
  until its first rotation, its present key after. This is part of the same step, before rotation
  relies on it. A registered key that is the own account of an identity that has rotated pays no
  escrow statement, like a retired key.
- A provider registered earlier with two different keys rotates only its acting key. Its statement
  key stays as it is: no call changes `Provider.public_key`, so a stolen statement key has no remedy
  there but leaving and registering again.
- When the two are the same, the rotation replaces `Provider.public_key` and the `ProviderByKey` entry.

### What a new key must be

It signs the rotation itself, is not the zero account (which is no identity either), has account nonce
0, is not retired, is no identity's present key, is not an identity that has rotated, is no registered
`Provider.public_key`, is not the sudo key account, and holds no provider, validator or governance
record (a reaped account has nonce 0 again). For a provider identity it is Ed25519, the only kind
statements are verified with. The list of records only keeps a new key from orphaning its own roles, so
a pallet added later extends it.

Identities, present keys and retired keys are three disjoint sets, checked on both paths: neither
path accepts as identity an account that is somebody's present key or a retired key. The sudo key
account cannot be an identity: `act_as` refuses `sudo`, so a rotated sudo account could not pause.
It is changed with `Sudo::set_key`, through governance, and never to a present or a retired key.

### A retired key

A transaction extension that adds no bytes has three rules: a retired key signs nothing, an identity
that has rotated signs nothing with its own account, and a present key signs only `act_as` and balance
transfers. After the first rotation the identity's own account is therefore refused, and a second
rotation still works. The extension runs before the nonce and fee checks and
passes non-signed origins through. It is the only place that refuses retired keys, which holds while
three facts do, each held by a test that fails when it stops being true: no unsigned or authorized
call exists, no other call dispatches a call for its signer than `act_as` and `sudo`, and the only
signature checked inside a call reads the present key. A rotation followed by an extrinsic of the old
key in the same block is refused. The transaction version moves with this step.

The rotation returns the outgoing key's balance to the identity (not at the first rotation, where the
identity's own account is that key), then moves up to 250 units to the new key for fees (ADR-046 Amendment 3:
what an order withdraws at signing has to fit). That amount and the burn come from the identity's free
balance. The rotation never fails for the fee amount, which shrinks to what is there. An identity whose
balance is all held needs funds sent to it first.

### History and price

`RetiredKeys` and `KeyHistory` are never pruned: pruning a retired key would make it usable again.
There is no minimum interval, which would block a second urgent rotation. Each rotation burns a fixed
amount, a runtime constant of 10 units, provisional until the owner confirms it.

`KeyHistory` validates an old signature only for data the chain had itself recorded before that key's
last block (an event-log anchor, an accepted statement). A date written by the signer proves nothing.

### A tenant's call in a block

A verifier that looks for a call of an identity in a block also looks inside `act_as`. It counts that
call only if the extrinsic succeeded: the chain already refused any signer but the present key.

### Scope

Runtime, Agent and network-validator daemon together are what v3.0 needs. The Control Plane, `tenantctl`
and the SDKs follow in pull requests of their own. Until the Control Plane follows, `agent-cli
rotate-key` refuses to run when a Control Plane is configured.

Off chain, the old key keeps working wherever a verifier has not moved. Each of these reads
`Provider.public_key` from finalized state and refuses a retired key before rotation counts as
protection there (for a provider with two keys a rotation changes nothing off chain): the Control Plane,
storage nodes (write and read grants), gateways (join), snapshot orders, validators' probes, the
event-log verifier and the Agent's validator allowlist (`ActiveValidatorSet` lists identities, so the
Agent reads each one's present key). Validators' probes, the mailbox's endpoint records and the Agent's
validator allowlist have moved, with the `rotate-key` commands. Storage clients read
`Provider.public_key` and follow it. What a Control Plane verifies has not: hence `rotate-key` refuses
to run behind one. Snapshot orders are signed by the consumer, so a provider's rotation does not touch
them. The gateway join and the event-log verifier have no check of the provider's key yet: whatever adds one
must read the present key, and `KeyHistory` for older entries.

### Limits that stay

- A stolen key can rotate first and lock its owner out (ADR-012 §4 allows no recovery path; governance
  can still suspend). A key lost without a prior rotation is unrecoverable.
- A tenant's rotation changes who signs chain calls only. Keys derived from the old seed (the
  secret-update key in a delivered spec, delivery salts) stay valid for existing leases, so after a
  theft the tenant also ends and schedules them again.
- The rotation call leaves the provider's published encryption key as it was. `agent-cli rotate-key`
  replaces that key too, and the Agent publishes the new one at its next start. Until then, new
  deliveries are still sealed to the old one. What was already delivered to the old key stays readable
  to whoever stole it, so after a theft the tenants also change the secrets in those deliveries.
- Consensus keys (Aura, GRANDPA) are not rotated here. With no session pallet, only a runtime upgrade
  changes them.

## Amendment 7: the result of a vote stays on chain (Accepted, 2026-12-23, issue #795)

Accepted by the coordinator under Florian's delegation (a technical choice, no money and no power moves).

A proposal leaves the state when it is executed or expires, and only its events say how it ended. A
reader that did not follow the chain, or a node that pruned the block, cannot show what was decided.
An index kept by the Control Plane would show it, but nobody could check that index against finalized
state. So the chain keeps the results itself, within a fixed size.

### What is kept

`pallet-governance` writes one `EndedProposal` in the same call that removes the proposal:

| Field | Content |
|---|---|
| `proposal_id` | the id of the proposal |
| `call_index` | pallet index and call index of the proposed call, in the runtime of `created_at` |
| `call_hash` | the hash the events carry |
| `outcome` | `Executed`, `Failed` with the error, `Expired` or `Outdated` |
| `approvals`, `rejections` | the votes cast |
| `created_at`, `ended_at` | block of the proposal, block of its end |

- `Executed` and `Failed` say whether the call ran as `Root` (§7's named calls).
- `Outdated` is a proposal removed after a runtime upgrade (Amendment 4's addendum). `Expired` is any other whose
  window closed. There is no `Cancelled`: no call withdraws a proposal.
- The counts are the votes cast, not the tally: a voter that has left the electorate since is still in
  them. The threshold is checked on the electorate at execution, as before.
- The call itself is not copied. It is in the `propose` extrinsic of block `created_at`, and its hash checks it.
  A voter's own choice stays in the `VoteCast` events.
- No personal data, as in §9: the archive does not even name an account.

### Bounds

- The last 256 proposals that had been approved, and the last 256 that had not, in two separate rings.
  The oldest entry of a ring is overwritten. About 80 bytes an entry, 40 KB in all.
- **Two rings, because expiring is free.** One validator may keep letting its own four proposals expire.
  In a single ring it would push every decision out in about a week. An entry of the approved ring needs two thirds of the
  electorate.
- `EndedProposalCount` counts the ends of each ring. The n-th entry, from 0, is in slot `n % 256`, so a reader finds
  the newest one without listing the map.

### Consequences

- `execute` and `expire` do one more read and two more writes. No call changes, so a signed transaction
  keeps its form.
- No migration: what ended before this version is not in the archive. Its events remain in the blocks.
- An error in `Failed` is numbered by the runtime of `ended_at`.
- Changing the size of the rings moves the slots, so it needs a migration.

Tests required: each outcome is archived with its counts and blocks; an approved proposal nobody executed is
in the approved ring; the oldest entry goes first; proposals one validator lets expire push out no
approved one; the runtime archives a real executed call under its own index.
