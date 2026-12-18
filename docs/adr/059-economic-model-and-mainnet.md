# ADR-059: Public network economic model and mainnet launch plan

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card and Florian's message
accepting the recommendations for questions 1 to 9, with the two adjustments below). This acceptance
does not authorize implementation: every gate named in the Decision section still applies, including
the mainnet prerequisites. No code, runtime constant, chain spec or genesis file is changed by this
document.

Refs #353.

**Numbering note.** `059` is the number requested for this document. At the base commit (`645b49f`)
the highest ADR on `main` is `051`, and `052`–`058` are not on `main`. ADR-012's Consequences say an
unplanned ADR takes the next integer free at acceptance, so the number may change at acceptance.

## Context

### What issue #353 asks for

Issue #353 asks for an ADR that fixes the economic model of a public network: the unit tenants pay in,
the nature of Reward Points, issuance and inflation, protocol fees (ADR-030), and treasury governance
(ADR-049). It also asks for a price model (providers set prices, the market discovers them, and
self-dealing is contained, per ADR-047 Amendment 1), an economic simulation before any launch (Sybil,
self-dealing and cartel attacks), and a mainnet launch plan with genesis, audit (#341), a prior
testnet (#340) and measurable go/no-go criteria. Its acceptance criteria are an accepted ADR, a
published simulation, and a launch plan with go/no-go criteria. This document covers the ADR and the
launch plan. It does not produce the simulation; §Tests required says what the simulation must show.

### Today's state, read from code (commit `645b49f`)

Every line reference below was checked in this worktree.

**Native unit and balances.**

- The runtime's balance type is `u64` (`blockchain/runtime/src/lib.rs:984`), with
  `ExistentialDeposit = 1` (`:954`). The `pallet_balances` instance is the only currency
  (`:673`, `pallet-balances` is the `Currency` for escrow at `:2127`, provider registry at `:1190`,
  and network validator at `:1713`/`:2032`).
- The chain spec names the token `OINF` with `tokenDecimals = 0`
  (`blockchain/node/src/chain_spec.rs:11-12`). The unit is therefore whole units only.
- Genesis balances exist only in the two dev presets: the sudo account gets `1_000_000`, and an
  optional funder account gets `1_000_000` (`blockchain/node/src/chain_spec.rs:94-96`). The chain
  spec builder covers the `dev` and `local` presets only (`blockchain/node/src/chain_spec.rs:16-46`,
  `blockchain/node/src/command.rs:30-32`).
- **No mainnet chain spec, no genesis allocation table, no total-supply cap and no issuance schedule
  exist in the repository.** A grep for `mint`, `deposit_creating`, `.issue(`, `burn_from` and
  `burn_into` finds no production mint path: the only mint is the benchmark-only `endow_account` helper
  (`blockchain/runtime/src/lib.rs:2280`). Total issuance therefore changes only through genesis
  endowments, the fee burn in §Transaction fees below, and slashing burns.
- The local-only `fund-account` command transfers from a genesis-endowed account and is documented as
  "local dev bootstrap only" (`control-plane/cmd/controlplane-admin/main.go:32-36`).

**Transaction fees (ADR-046, implemented).**

- `pallet_transaction_payment` is wired. `ChargeTransactionPayment` sits in the transaction extension
  (`blockchain/runtime/src/lib.rs:646`), configured at `:1028-1050`.
- Fees are burned: `OnChargeTransaction = FungibleAdapter<Balances, ()>` (`:1038`), so the withdrawn
  fee is dropped rather than paid to a treasury or block author. `FeeMultiplierUpdate = ()` keeps the
  multiplier constant (`:1030-1045`).
- The burn is tested: `settle_provider_reward_pays_its_fee_and_the_fee_is_burned`
  (`blockchain/runtime/src/lib.rs:3371`), with the issuance-decrease assertion at `:3446-3451`.
- Issue #230 (the ADR-046 implementation) is closed. The deposit hold reason exists in
  `blockchain/pallets/provider-registry/src/lib.rs:216` (`HoldReason`).

**Protocol usage fee (ADR-030, implemented; a second fee path).**

- Escrow funds are reserved from the payer (`blockchain/pallets/escrow/src/lib.rs:1300`, `reserve`).
  Settlement repatriates the reserved amount to the provider and the fee to `TreasuryAccount`
  (`:1372-1404`, `split_fee` at `:2334`).
- `FeeBasisPoints` defaults to `100` (1%) (`blockchain/pallets/escrow/src/lib.rs:959-961`) and is capped
  by `MaxFeeBasisPoints = 2_000` (20%) (`blockchain/runtime/src/lib.rs:798`, `:2151`).
- `split_fee` returns `ArithmeticOverflow` or `TreasuryAccountNotConfigured` instead of silently
  skipping the fee (`blockchain/pallets/escrow/src/lib.rs:2334-2346`). `TreasuryAccount` has no default
  and must be set by governance (`:979-980`).
- The fee is computed as `charged_amount * fee_bps / 10_000` with integer division
  (`:2341-2345`). `MinEscrowAmount = 100` (`blockchain/runtime/src/lib.rs:786`). With the 1% default,
  the smallest fee on the minimum escrow is `100 * 100 / 10_000 = 1` unit. Integer division floors, so
  any charge with `charged_amount * fee_bps < 10_000` pays a zero fee. A lower rate, or a finer unit
  with the same floor, makes this reachable. The effect depends on the unit (see redenomination below).
- `set_fee_basis_points` and `set_treasury_account` are gated by `FeeGovernanceOrigin = EnsureRoot`
  (`blockchain/pallets/escrow/src/lib.rs:1860-1861`, `:1879`; `blockchain/runtime/src/lib.rs:2145`).
  Today a single sudo-controlled origin decides where protocol fees go.

**Slashing burns (ADR-036, implemented in part).**

- Provider slashing burns with `slash_reserved` and drops the imbalance
  (`blockchain/pallets/provider-registry/src/lib.rs:813-814`).
- Validator slashing burns the same way (`blockchain/pallets/network-validator/src/lib.rs:1332-1333`).
- The provider-slashing pallet exists (`blockchain/pallets/provider-slashing/`). Its burn behaviour
  is stated in its module docs (`blockchain/pallets/provider-slashing/src/lib.rs:34`).

**Reward Points (ADR-047, partly implemented).**

- Reward Points are a separate `u64` ledger, `RewardBalances`, and are not `Balances`
  (`blockchain/pallets/rewards/src/lib.rs:264-265`, type `RewardPoints = u64` at `:232`).
- `claim_reward` removes the points and emits `RewardClaimed`. It does **not** credit any
  `Balances` account (`blockchain/pallets/rewards/src/lib.rs:452-462`). A claim therefore converts
  points into nothing that can be spent or transferred today.
- `settle_provider_reward` is implemented and permissionless (`blockchain/pallets/rewards/src/lib.rs:526`),
  with the Amendment 1 payment conditions.
- `calculate_reward` is still gated by `RewardOrigin` (`blockchain/pallets/rewards/src/lib.rs:398`),
  which is `EnsureRoot` (`blockchain/runtime/src/lib.rs:1925`). ADR-047 §4 says `RewardOrigin` is
  removed. It is not removed at this commit.
- Validator-side points are credited through `accrue_points`, called from the validator scoring path
  (`blockchain/runtime/src/lib.rs:2012`, `blockchain/pallets/rewards/src/lib.rs:674`).
- No function converts Reward Points into `OINF`. There is no issuance from points.

**Origins that hold economic power today.**

- `DisputeOrigin`, `PauseOrigin` and `FeeGovernanceOrigin` are `EnsureRoot` on the escrow pallet
  (`blockchain/runtime/src/lib.rs:2140-2145`). ADR-043's Context table (§Context, "What the Control Plane does
  today") places `pallet_sudo` with the bridge account, and the dev chain spec sets the sudo key
  (`chain_spec.rs:114`).
- `RewardOrigin` is `EnsureRoot` (`blockchain/runtime/src/lib.rs:1925`).
- `pallet-collective` and `pallet-treasury` are not in the runtime (`blockchain/runtime/src/lib.rs`
  and `blockchain/runtime/Cargo.toml` have no references; ADR-049 §1 confirms this for collective).

**Governance (ADR-049, accepted, not implemented).** ADR-049 is accepted and specifies a
validator-quorum governance pallet with a two-thirds threshold, `VotingPeriod = 1,800` and
`ExecutionDelay = 14,400` (ADR-049 Status). No `pallet-governance` exists under
`blockchain/pallets/` (directories: `availability`, `escrow`, `lease`, `network-validator`,
`provider-registry`, `provider-slashing`, `reputation`, `resource-market`, `rewards`, `scheduling`,
`scheduling-benchmarks`).

**Pricing.** `blockchain/pallets/resource-market/src/lib.rs` has no price field. A search for `price`
returns no match. Offers carry capacity, not a price. The economic model therefore has no price
discovery on-chain today.

**Not implemented (stated explicitly).**

- Token supply cap, issuance, emission, inflation, or any inflation schedule.
- A genesis allocation for a public network, and a mainnet chain spec (only `dev` and `local` exist).
- Redenomination. ADR-046 §6 names it a prerequisite for a public network. `Balance = u64` with
  `tokenDecimals = 0` (`chain_spec.rs:12`) is still in place.
- Any treasury pallet or account default. `TreasuryAccount` is unset until governance sets it.
- A conversion from Reward Points to a transferable unit.
- A measured price model, or a published economic simulation (none in the repository).
- The tenant on-chain identity needed for tenant-paid leases (ADR-045). ADR-045 is not on `main` at
  `645b49f`; ADR-046 cites it as PR #233.
- Governance pallet (ADR-049).
- Test vectors for a public-network economy (none found under `blockchain/`).

### Gates that must be met before mainnet

Mainnet is a Stage-1-and-later decision (ADR-043 §6, ADR-012 §5). The launch gates are:

| Gate | Status at `645b49f` | Source |
|---|---|---|
| Testnet multi-operator work (#340) | Open | issue #340 |
| Independent security audit and measurable SLOs (#341) | Open | issue #341 |
| ADR-049 governance in place (validator quorum, timelock) | ADR accepted; pallet not implemented | ADR-049 Status; `blockchain/pallets/` |
| Kill-test rows K1–K7 and K9 pass without a Control Plane (ADR-043 §2, §6) | Not verified; K1–K7 are the Stage 1 exit | ADR-043 §2, §6 |
| Agent chain access and pull dispatch (ADR-044) | Accepted; implementation not verified here | ADR-044 Status |
| Tenant on-chain identity and spec delivery (ADR-045) | Not on `main` | ADR-043 §5 |
| Transaction fees and anti-spam (ADR-046) | Accepted, implemented (#230 closed) | `blockchain/runtime/src/lib.rs:646,1028` |
| Validator-driven challenges and derived rewards (ADR-047) | Accepted; `RewardOrigin` still present | `blockchain/pallets/rewards/src/lib.rs:398` |
| Redenomination (ADR-046 §6) | Not done | `chain_spec.rs:12` |
| Economic simulation published (#353 acceptance) | Not done | none in repository |

The gate for the Control Plane to hold no authority over funds is ADR-043 §6 Stage 1 exit: "no
`EnsureRoot` origin is held by the Control Plane outside ADR-041's bounded emergency set". ADR-049 §7
defines that bounded emergency set as `PauseOrigin` and emergency-classified calls.

## Decision

This section records options and a recommendation for each. Each recommendation is a proposal, and
each item is also listed under "Open questions for the accepting reviewer". Nothing below becomes
binding until the owner accepts it.

### 1. Economic unit for tenants

- **Option A — OINF, the existing native currency.** Tenants fund escrow in `OINF`
  (`Balances`, `blockchain/runtime/src/lib.rs:984`). Matches today's mechanism. Requires redenomination
  to be usable on a public network.
- **Option B — Fiat- or stablecoin-denominated settlement.** Needs an external price source. Any price
  oracle is an off-chain authority, which ADR-043 §1 does not allow the Portal to hold, and which no
  Stage-1 gate covers.
- **Option C — Points only, no transferable unit for tenants.** Tenants pay points that do not exist
  today. Incompatible with escrow, which reserves `Balances` (`escrow/src/lib.rs:1300`).

**Recommendation.** Option A. Use `OINF` as the only transferable unit, and price in it. Do not add a
fiat oracle. Hold the public launch until redenomination (ADR-046 §6) is designed.

### 2. Nature of Reward Points

- **Option A — Non-transferable accounting points, as today.** `claim_reward` removes points and
  emits an event (`rewards/src/lib.rs:452-462`), and nothing is paid out. Points are a score for
  reputation and reward accounting, not money.
- **Option B — Points convert to `OINF` at a governed rate.** This is issuance. It needs a supply
  policy (§3) and a conversion mechanism that does not exist.
- **Option C — Points are transferable.** Creates a second token with no supply cap. Not recommended.

**Recommendation.** Option A for the first public network. Any conversion to `OINF` is a separate
accepted ADR with its own supply policy. Until then, a provider or validator is rewarded in points
only, so the economic incentive for providers is not yet money. The owner must confirm this is the
intended behaviour.

### 3. Supply, issuance and inflation

- **Option A — Fixed genesis supply, no protocol issuance.** Only genesis endowments exist, and fees
  and slashing burn. Supply is non-increasing. This matches the current code, which has no mint path.
- **Option B — Protocol emission to validators or providers.** Needs a mint path, an emission
  schedule, and an inflation cap in the runtime. None exists.
- **Option C — Emission to the treasury only.** Needs a treasury account and a governance rule. None
  exists.

**Recommendation.** Option A for the first mainnet. It needs no new mint path. If providers and
validators are to be paid in `OINF`, that is Option B or C and needs its own ADR with a hard cap, and
an emission schedule that the simulation (§Tests required) stresses under Sybil and cartel attacks.

### 4. Burn

- **Current state.** Transaction fees and tips are burned (ADR-046 §1; `runtime/src/lib.rs:1038`).
  Slashed funds are burned (ADR-036 §3; `provider-registry/src/lib.rs:814`,
  `network-validator/src/lib.rs:1333`).
- **Option A — Keep all current burns.** Simple and already implemented. Spam costs money and is
  removed from supply.
- **Option B — Route part of fees to validators or a treasury.** Needs the treasury and a governance
  rule, plus a split constant. ADR-046 §1 deferred this.

**Recommendation.** Option A. Keep the burns. Do not add a validator fee share until ADR-049
governance and an economic reason exist, as ADR-046 §1 says.

### 5. Protocol usage fee (ADR-030) and the treasury

- **Current state.** The escrow fee is `100` basis points (1%) by default, capped at `2_000` basis
  points (20%) (`escrow/src/lib.rs:959-961`; `runtime/src/lib.rs:798`). It goes to `TreasuryAccount`,
  which is set by `FeeGovernanceOrigin = EnsureRoot` (`runtime/src/lib.rs:2145`).
- **Option A — Keep the ADR-030 take rate, governed by validator quorum.** Move
  `FeeGovernanceOrigin` from `EnsureRoot` to the ADR-049 governance origin before any public fee.
- **Option B — Zero protocol fee at launch.** Escrow still works. Removes the treasury problem for
  the first mainnet. Revisit with governance in place.
- **Option C — Keep `EnsureRoot`.** This is the single-key authority ADR-012 §2 and ADR-043 §6 require
  to be removed before Stage 1 exit.

**Recommendation.** Option B for the first mainnet, then Option A once ADR-049 governance exists and
`FeeGovernanceOrigin` is moved to it. Do not use Option C on mainnet. The treasury account must be
set through that governance origin, never by the Control Plane bridge key.

### 6. Price discovery and provider-set prices

- **Current state.** Offers have no price field (`resource-market/src/lib.rs`; no `price` match).
- **Option A — Providers post prices in offers, and tenants choose.** Requires a price field,
  bounded and integer, on `Offer` (a runtime change with a `spec_version` bump, see Consequences).
- **Option B — Off-chain price list served by the Portal.** The Portal then sets the price, which
  ADR-043 §1 forbids for anything that moves funds.
- **Option C — Governance sets a price schedule.** Re-centralizes pricing on one origin.

**Recommendation.** Option A, bounded and integer-only, with prices in `OINF` per unit of committed
CPU, RAM, storage and network. A price field is a runtime change, so it needs a `spec_version` bump
and a migration. Self-dealing is contained by the Amendment 1 payment rule and by a per-lease cap
(§7).

### 7. Self-dealing containment

- **Current state.** ADR-047 Amendment 1 names "provider as its own tenant" as a residual. It is
  not closed. The rule is that a provider acting as its own tenant pays fees and the protocol fee,
  both burned or sent to the treasury.
- **Option A — Cap a lease's reward points at a multiple of the protocol fee it paid.** ADR-047
  Amendment 1 proposes this as a natural follow-up. Needs a constant and an implementation.
- **Option B — Accept the residual.** Relies on the cost of self-dealing exceeding the reward. Not
  measured.

**Recommendation.** Option A, with the multiple set by the simulation. Option B is not acceptable
without simulation data. Note that the transaction-fee burn (ADR-046) and the escrow fee to treasury
both cost the self-dealer, so the cap must use the protocol fee paid, not the transaction fee.

### 8. Redenomination

- **Current state.** `tokenDecimals = 0` (`chain_spec.rs:12`), `Balance = u64`, and
  `ExistentialDeposit = 1` (`runtime/src/lib.rs:954`). Stakes are `1_000` (`runtime/src/lib.rs:734`).
  ADR-046 §6 notes that the smallest fee on a stake of `1_000` is 0.1%. Integer division floors
  smaller fees to zero (`escrow/src/lib.rs:2341-2345`).
- **Option A — Redenominate with more decimals before mainnet.** ADR-046 §6 requires it. Touches
  every constant and genesis balance.
- **Option B — Launch with the current unit.** Accepts the floor-to-zero fee for small escrows and
  coarse stakes.

**Recommendation.** Option A, in a separate ADR and change, before any public genesis. The number
of decimals is an owner decision; the chain spec's `tokenDecimals` must match it.

### 9. Mainnet launch sequence

- **Option A — Testnet (#340), then audit (#341), then Stage-1 exit, then mainnet genesis.** The
  order follows ADR-012 §5 and ADR-043 §6.
- **Option B — Mainnet at Stage 0, under the Control Plane.** Rejected: it adds Control Plane
  authority over funds and fails the K1–K9 kill test (ADR-043 §2).

**Recommendation.** Option A. Mainnet genesis is not a Stage 0 event.

### 10. Launch go/no-go criteria

These must be measurable before any mainnet genesis. Each names a source.

1. The kill test K1–K9 passes on a network with at least `MinQuorum` (3) independent Network
   Validators and no Control Plane or Portal running (ADR-043 §2).
2. The testnet multi-operator run (#340) has run for one full release without a fee or payout
   incident. ADR-046 §7 step 2 says the same of fees.
3. The audit (#341) has no open critical or high finding on the economic pallets (escrow, rewards,
   provider-registry, network-validator, provider-slashing, runtime).
4. The economic simulation is published, and its results are used to set the constants in §6, §7 and
   §5 (see §Tests required).
5. ADR-049 governance is implemented and `FeeGovernanceOrigin`, `DisputeOrigin`, `PauseOrigin` and
   `RewardOrigin` are moved to it or to its bounded emergency set.
6. Redenomination is done and `tokenDecimals` matches the chosen unit.
7. A genesis allocation table is published with a hash, and every account in it is named.
8. A rollback path exists (§Rollout and rollback).

### 11. Genesis allocation

- **Current state.** None for a public network (`chain_spec.rs:94-96` covers dev only).
- **Options.** Allocation to providers, validators, the protocol treasury, the team or a community
  pool, each with caps and vesting. Vesting needs a pallet; none exists.
- **Recommendation.** Do not choose an allocation in this ADR. The owner names the categories and
  amounts in a separate ADR. Any allocation must be published with its hash in the chain spec before
  genesis.

## Threat model

Each row names the attacker, the asset, the mechanism that exists today, and the residual.

| Threat | Asset at risk | Mitigation today | Residual / required |
|---|---|---|---|
| Sybil accounts to spam requests | Block space, storage | Fees and deposits (ADR-046 §1, §3); `MaxPendingPerConsumer` (ADR-046 §4, pending implementation) | Cost grows linearly with accounts; simulation must price it |
| Provider as its own tenant (self-dealing) | Reward points, escrow fee | Amendment 1 payment rule (ADR-047); protocol fee and transaction fee burned or sent to treasury | No cap on points per lease. §7 cap required. Simulation required |
| Validator cartel | Scoring, rewards | Bonded set, quorum (`MinQuorum = 3`), slashing (ADR-036) | Collusion of bonded validators is not priced. Simulation required |
| Fee-routing capture | `TreasuryAccount`, `FeeBasisPoints` | `FeeGovernanceOrigin = EnsureRoot`, bounded by `MaxFeeBasisPoints` (`runtime/src/lib.rs:2151`) | One key. Must move to ADR-049 governance before any nonzero public fee |
| Control Plane bridge as funds custodian | Balances of bridge account (custodial path ADR-045 §1) | Bridge account pays fees like any signer (ADR-046 §5) | The Control Plane may not hold or move funds (ADR-043 §1). Bridge `EnsureRoot` surfaces (§Context) must be removed before mainnet |
| Silent issuance through a new mint path | Total supply | No mint path in production runtime | Any future mint path needs an ADR and a cap; a test must assert supply never increases outside genesis |
| Reward points used as a shadow currency | Trust in points | `claim_reward` credits nothing (`rewards/src/lib.rs:452-462`) | If conversion is added, Reward Points become issuance. Needs §2 ADR |
| Rounding to zero on small escrows | Provider payout | Integer division floors (`escrow/src/lib.rs:2341-2345`) | Zero-fee dust escrows. Redenomination (§8) or minimum fee |
| Overflow in fee, deposit or points arithmetic | Balances, points | Checked arithmetic (`checked_mul`, `checked_add`, `saturating_sub` in the cited code) | Must be covered by boundary tests at `u64::MAX` |
| Genesis concentration | Governance and fees | Dev genesis only | Allocation must be published, capped and vested (§11) |
| Price manipulation through offers | Tenant spend | No price field today | Price field must be bounded and integer (§6); simulation required |
| Tenant payload or personal data on-chain via economic records | Privacy | ADR-012 §3, AGENTS.md "Permanent" rules | Economic records carry only account ids, amounts and hashes. No payload, log, metric or secret |

**Explicitly not solved here:** operator-level collusion (ADR-012 §2), where distinct accounts run by
one operator are indistinguishable on-chain. It needs attestation (#60, #61) and is named as a
residual in ADR-049.

## Tests required

A future implementation must pass the following before mainnet. Each is a required test, not a
suggestion. Each names where it is tested.

1. **Supply invariant.** Total issuance changes only by genesis, by fee burn and by slashing burn.
   Property test over fund, complete, refund, dispute, stream and settle paths. Extends
   `runtime/src/lib.rs:3446-3451`.
2. **No mint outside genesis.** A test asserts no extrinsic in the production runtime increases
   `Balances::total_issuance` except through genesis.
3. **Fee burn.** Existing test `settle_provider_reward_pays_its_fee_and_the_fee_is_burned`
   (`runtime/src/lib.rs:3371`) stays, and gains cases for the zero-fee dust boundary.
4. **Treasury fail-closed.** `split_fee` with a nonzero fee and no `TreasuryAccount` returns
   `TreasuryAccountNotConfigured` (`escrow/src/lib.rs:2340`), and no balance moves.
5. **Fee cap.** `set_fee_basis_points` above `MaxFeeBasisPoints` returns `FeeExceedsCap`
   (`escrow/src/lib.rs:1863-1864`) and leaves storage unchanged.
6. **Origin tests.** `set_fee_basis_points`, `set_treasury_account`, `resolve_dispute` and
   `set_paused` reject the bridge's signed origin and accept only the governance origin once ADR-049
   replaces `EnsureRoot`. A test asserts the Control Plane account cannot call them.
7. **Reward points not money.** `claim_reward` does not change `Balances` (the existing behaviour,
   `rewards/src/lib.rs:452-462`). If conversion is added, the test is replaced by the conversion's own
   tests.
8. **Self-dealing cap.** A provider paying its own escrow receives at most `multiple × protocol fee
   paid` in points (§7). Boundary test at the cap and one unit above it.
9. **Settlement eligibility.** The Amendment 1 tests (ADR-047, seven cases) pass: confirmed but unpaid
   refused; `Refunded` refused; inside `DisputeWindow` refused; disputed refused until resolved;
   payer not consumer refused; custodial consumer refused; duration clipped.
10. **Price field.** Offers with a price reject a zero, negative-equivalent or overflowing price. Price
    is an integer; no float. Bounded storage per offer.
11. **Redenomination.** Every economic constant and genesis balance is scaled by the same factor, and
    fee, deposit, stake and escrow boundaries behave identically after scaling (property test).
12. **Kill test.** K1–K9 (ADR-043 §2) run on a network with no Control Plane or Portal process. K1–K7
    and K9 are Stage 1 exit rows. A partial result is reported row by row.
13. **Spec and transaction version.** Each runtime change in this ADR's implementation bumps
    `spec_version` (currently `18`, `runtime/src/lib.rs:342`) and `transaction_version` when a call
    encoding changes (currently `10`, `runtime/src/lib.rs:493`), per the #255 working rule.
14. **Migration.** Storage changes (price field, fee parameters, points cap) ship with a versioned
    migration and a test of the upgrade from `spec_version 18`.
15. **Weights.** Every new extrinsic has a benchmark-derived weight, not a constant (blockchain
    AGENTS.md). `settle_provider_reward`'s hand-written bound (`rewards/src/lib.rs:10-17`) is replaced
    by a measured weight before mainnet.
16. **Economic simulation.** A published simulation of Sybil, self-dealing and cartel attacks, with
    inputs, code and results committed in the repository, and the parameters in §5, §6 and §7 set from
    its output. The simulation runs outside the runtime, is deterministic, and uses no float in the
    runtime. This is the #353 acceptance criterion.
17. **No tenant data on-chain.** A test or review asserts that no economic record carries a payload,
    log, metric or secret, only account ids, amounts, hashes and commitments (ADR-012 §3).

## Out of scope

- The exact values of fees, deposits, caps, prices, stakes and decimals. Those are chosen by the owner
  and set at implementation (ADR-046 §6), using the simulation.
- The genesis allocation, vesting and any token distribution (§11).
- The token's market value, fiat pricing and exchange listings.
- Tax, legal classification of the token, and jurisdictional treatment. ADR-049 §9 covers privacy and
  jurisdiction for identity; this ADR does not cover securities or tax law.
- The governance pallet's internals (ADR-049 owns them).
- Operator-level collusion (ADR-012 §2).
- Implementation of any item above. This ADR authorizes no code.

## Consequences

- **No code, runtime, chain spec or genesis file changes.** This is a documentation-only proposal.
- **Mainnet is gated.** No mainnet genesis may happen until the gates in §Context are met and the
  launch criteria in §Decision 10 hold. Mainnet is Stage 1 or later (ADR-043 §6, ADR-012 §5).
- **Fee economics stay as today until the owner decides.** Transaction fees are burned (ADR-046).
  Escrow fees go to `TreasuryAccount`, which is unset until governance sets it. Neither changes with
  this ADR.
- **Blockchain changes that follow must keep the runtime rules.** Every later change in this design
  is a runtime change and must be deterministic, use checked or saturating integer arithmetic, use no
  floats, have an explicit origin check on every extrinsic, and bound stored collections
  (blockchain/AGENTS.md; AGENTS.md "Security"). Each runtime change bumps `spec_version` (currently
  `18`) and `transaction_version` when call encoding changes (currently `10`), per the #255 rule,
  because a runtime change without a bump would let clients and nodes disagree about which code ran.
- **Permanent constraints apply.** No tenant payload, log, secret or personal data goes on-chain. Only
  hashes and commitments cross that line (AGENTS.md "Permanent"; ADR-012 §3). Detailed metrics stay
  off-chain, so the economic model may not price per-metric data on-chain.
- **Control Plane stays without authority over funds.** The bridge's root-gated surfaces listed in
  §Context (`FeeGovernanceOrigin`, `DisputeOrigin`, `PauseOrigin`, `RewardOrigin`) are Stage 1 exit
  items. Until they move to governance, the economic model is not Control-Plane-optional.
- **Reward Points stay non-transferable unless a new ADR says otherwise.** That is the current
  behaviour and the recommendation in §2.
- **Rollback (ADR-012 §7).** Fee parameters can be set back to zero by runtime upgrade
  (ADR-046 §7). Issuance and burns already executed cannot be reversed. Genesis cannot be rolled
  back. A mainnet launch therefore needs a runtime-upgrade rollback path under ADR-049 governance
  before genesis.
- **Documentation debt.** `CLAUDE.md` and `AGENTS.md` do not yet mention the economic model. A later
  change should reference this ADR once accepted.

## Decisions (accepted 2026-12-18)

- Q1 (economic unit): OINF only at launch. No fiat or stablecoin. Reason: a second unit needs its own ADR and a legal review.
- Q2 (Reward Points): non-transferable and not convertible to OINF on the first network. Reason: conversion now would create an unplanned issuance.
- Q3 (supply): fixed at genesis, with no protocol issuance until real usage is measured. Reason: no usage data yet.
- Q4 (burn): keep the burn of transaction fees and penalties. Reason: already wired and tested (ADR-046).
- Q5 (protocol fee): 0% at launch, with the treasury under governance first. The 1% rate of ADR-030 can come later. Reason: no fee until governance is in place.
- Q6 (price model): each provider publishes an integer price per unit in its offer, bounded. Adjustment: prices are quoted against a stable reference and settled in OINF at the current rate. This creates no second currency. Per-service prices (GPU, databases, queues, serverless, snapshots) are set by providers under this rule and are decided in their own ADRs. Reason: a cloud customer needs a stable price, and providers need a market price.
- Q9 (launch sequence): testnet with multiple operators (#340), then the audit (#341), then the end of stage 1, and only then genesis. No public genesis before the audit. Reason: the order follows the dependency in #255.
- Q12 (governance of fees, disputes, pause and rewards): move FeeGovernanceOrigin, DisputeOrigin, PauseOrigin and RewardOrigin to ADR-049 governance before any non-zero fee. Reason: no single actor may control fees.
- Q13 (simulation): an independent review produces the economic simulation. It is a mainnet gate and a gate before the price field is opened. Reason: no simulation exists yet (#353).
- Adjustment (genesis reserve): a small genesis reserve, under ADR-049 governance, subsidizes the first providers on the public testnet. Amount and categories stay open under Q11. Reason: without a reserve no provider has an incentive to join before clients arrive.
- Mainnet prerequisite (legal review): a legal review (France, PSAN and MiCA) is required before any public token circulates. Reason: the regulatory regime applies once a token is public.

## Open questions for the accepting reviewer

Each question has a recommendation (in §Decision) and must be answered by the owner.

7. **Self-dealing cap.** Cap a lease's points at a multiple of the protocol fee paid (recommended,
   §7)? What multiple, and set from which simulation output?
8. **Redenomination.** How many decimals (`tokenDecimals`)? Designed in a separate ADR before any
   public genesis (recommended, §8)?
10. **Go/no-go criteria.** Accept the eight criteria in §Decision 10, or change the thresholds (for
    example the number of testnet release cycles and the audit severity bar)?
11. **Genesis allocation.** Which categories, amounts, caps and vesting (§11)? Vesting needs a pallet
    that does not exist.
14. **ADR-045 dependency.** ADR-045 (tenant identity and spec delivery) is not on `main`. Confirm that
    tenant-paid leases wait for it.
15. **Rollback of mainnet economics.** Which origin can roll fee parameters back by runtime upgrade,
    and within what timelock?

## Verification

This is a documentation change. No build or test was run, and no `make` target applies to a Markdown
file.

- The worktree was created from `origin/main` at `645b49f`.
- Every code claim above was read from the worktree and cites a path and line number checked in this
  session. The grep searches named in the text were run against `blockchain/` and `control-plane/`.
- Items reported as not implemented were searched for and not found: a mainnet chain spec, a genesis
  allocation table, a supply cap, an issuance schedule, a treasury pallet, a collective pallet, a
  governance pallet, a price field on offers, and a Reward-Points-to-`OINF` conversion.
- ADR statuses were read from each ADR's Status section. ADR-044's implementation status was not
  verified.
- Issue states (#230 closed; #340, #341 and #255 open) were read from GitHub at the time of writing.
- No simulation has been run. The simulation is a requirement of this ADR, not a result.
