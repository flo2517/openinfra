# ADR-046: Transaction fees and anti-spam for a multi-signer chain

## Status

Accepted (by the repository owner, explicitly, in-session on 2026-12-08 — *« OK for ADR-046 »* —
after reviewing a full summary of this ADR's decisions and their reasoning). The Decision is accepted
as written, which settles all four Open questions in its direction: fees and tips are burned (§1);
the duties listed in §2 are refunded on first success; `MaxPendingPerConsumer` starts at 16 (§4);
redenomination is a prerequisite for a public network, designed in a separate change (§6). Nothing
here is implemented by this document; issue #230 carries the implementation.

This is the ADR that ADR-043 §5 names as the Stage 1 gate **"Transaction fees and anti-spam for a
multi-signer chain"**. It supersedes ADR-032's feeless assumption (§1 of that ADR) and keeps its
tip-based priority behaviour.

**Numbering note.** `046` follows ADR-045 (PR #233) in submission order. This branch is stacked on
#233's branch because it cites ADR-044 and ADR-045; it retargets to `main` once those merge.

## Context

### Why fees are now a gate

ADR-044 and ADR-045 (Accepted) both refuse to open on a public network before this gate:

- ADR-044 §7: *"Pull dispatch must not be enabled on a public network before #230 decides fees and
  anti-spam."*
- ADR-045 §7: *"tenant-signed submission must not open on a public network before #230 decides fees,
  since every tenant becomes a signer."*

Until now, almost every extrinsic was signed by one account, the bridge, plus a small set of bonded
Network Validators and providers. ADR-043's end state makes tenants, Agents, validators and relayers
sign their own extrinsics, and `schedule_workload` is permissionless by design (ADR-038 §2).

### What the runtime does today, read from source

- **No fees at all.** The transaction extension tuple is `AuthorizeCall`, `CheckNonZeroSender`,
  `CheckSpecVersion`, `CheckTxVersion`, `CheckGenesis`, `CheckEra`, `CheckNonce`, `CheckWeight`,
  `WeightReclaim`, `ChargeTip` (`blockchain/runtime/src/lib.rs:130-141`). `ChargeTip`
  (`:82`, `pub struct ChargeTip(#[codec(compact)] pub u64)`) only turns the tip into transaction
  priority; it withdraws nothing (ADR-032 §1–§2).
- **ADR-032 rejected `pallet-transaction-payment` for a reason that no longer holds.** Its §1:
  wiring it *"would mean every account that ever signs an extrinsic — today, only the one shared
  bridge/sudo account — must hold a sufficient free balance and would be debited on every call."*
  Under ADR-043 that is exactly the property the chain needs.
- **Weight limits bound a block, not access to it.** `CheckWeight` stops one block from overflowing;
  it does nothing to stop one account from filling every block. ADR-038's threat model leans on
  *"the standard Substrate transaction-fee/weight-limit defense"*, but the fee half does not exist.
- **Balances.** `Balance = u64` (`:755`), `ExistentialDeposit = 1` (`:321`), `MinProviderStake =
  1_000` (`:254`), `MinValidatorStake = 1_000` (`:204`). The smallest unit is 0.1% of a stake. That
  is too coarse to price a single extrinsic finely (§6).
- **Funds are locked with plain reserves.** Bonds and escrow use `Currency::reserve`
  (`blockchain/pallets/network-validator/src/lib.rs:575`, `blockchain/pallets/escrow/src/lib.rs:980`),
  and escrow's own comments note the codebase *"predates `fungible::MutateHold`/`HoldReason`"*
  (`escrow/src/lib.rs:29,297`). ADR-036 §5's guard keeps any account to at most one of {Network
  Validator, escrow payer, bonded provider}.
- **Some duties are already signed by their owners.** In `pallet-availability`, `submit_heartbeat`
  and `submit_response` are `ensure_signed` by the provider (`blockchain/pallets/availability/src/
  lib.rs:237-238,298-303`); `submit_proof` uses the validator-only `ProofOrigin` (`:334`), and
  `pallet-reputation::submit_score` the validator-only `UpdateOrigin` (`reputation/src/lib.rs:159-164`).
- **A protocol fee already exists, for a different purpose.** ADR-030 takes a percentage of escrow
  payouts at settlement, paid into a governed treasury account. It prices *use of the market*, not
  *access to block space*.

## Decision

### 1. Wire `pallet-transaction-payment`, replacing `ChargeTip`

The runtime adds `pallet-transaction-payment` and replaces `ChargeTip` with `ChargeTransactionPayment`
at the same position in the extension tuple.

- **Fee = base fee + length fee + weight fee**, integer-only (`AGENTS.md` runtime rules), with a
  linear `WeightToFee` and `LengthToFee`, and a **constant fee multiplier** to start. A dynamic,
  congestion-driven multiplier is a later change, made only once real load data exists.
- **Priority keeps working.** `ChargeTransactionPayment` derives priority from tip and fee, so
  ADR-032's resubmission behaviour (a higher tip displaces a stuck extrinsic) is preserved.
- **The wire format does not change.** `ChargeTip` encodes one `Compact<u64>` tip, and
  `ChargeTransactionPayment` encodes one `Compact<Balance>` tip with `Balance = u64`: the same bytes.
  The Go `signCall` (ADR-032 §3) and any client keep encoding the same `extra`. The extension's
  identity changes, so `transaction_version` is bumped, as ADR-032 §5 did.
- **Fees and tips are burned.** They go to no account. Chain Authorities are not economic actors
  (ADR-012 §1), the treasury already earns ADR-030's protocol fee, and burning means nobody earns
  more when the chain is spammed. Paying them to block authors or to the treasury can be revisited
  with ADR-041's governance, once there is an economic reason.

### 2. Protocol duties are free when they succeed

Some extrinsics are duties: the protocol needs a specific party to submit them, and charging an
honest party for doing its job would push it to skip the job. These are **charged up front and
refunded on success** (`Pays::No` in the post-dispatch info), the standard Substrate pattern:

| Duty | Signer | Refunded when |
|---|---|---|
| `confirm_deployed_by_provider` (ADR-044 §2) | the lease's provider | it records the first confirmation for that lease |
| Phase B provider failure report (ADR-044 §2) | the lease's provider | it releases an unconfirmed lease the provider holds |
| `submit_response` (availability challenge) | the challenged provider | it answers an open challenge addressed to it |
| `submit_heartbeat` | the provider | at most one refunded heartbeat per heartbeat interval (the interval rule is set at implementation; the pallet has no such window today) |
| `submit_proof`, `submit_score` | an active Network Validator | the submission is accepted for a round it is assigned to |

A duty that fails, or repeats one already recorded, **keeps its fee**. Spam therefore costs money,
and honest work costs nothing.

**Operational float.** The up-front charge needs free balance. Providers and validators keep a
small free balance next to their bond; the Agent and the validator daemon report a degraded state
when it falls below a configured threshold, never failing silently.

### 3. Deposits for state that outlives the transaction

Fees pay for block space. State that stays in storage needs a **refundable deposit**, so that the
cost of growing state scales with the state.

- **`schedule_workload`** holds a `SchedulingDeposit` from the caller: a fixed part plus a per-byte
  part covering ADR-045's `delivery` locators. It is released when the lease reaches a terminal
  state, is completed, or is abandoned.
- **`set_encryption_key`** (ADR-045 §3) holds a small deposit, released when the key is removed.
- **Deposits use a dedicated hold reason** (`fungible::MutateHold` with a `HoldReason`), never
  `Currency::reserve`. A plain reserve would be indistinguishable from bonds and escrow, and would
  interfere with ADR-036 §5's role guard. This is the first use of holds in the runtime, so the
  implementation must confirm that the existing reserve-based guards ignore holds.

### 4. A per-account bound on unconfirmed requests

`pallet-scheduling` limits each consumer account to `MaxPendingPerConsumer` unconfirmed scheduled
leases (proposed 16). A Sybil attacker can create many accounts, but every account must be funded
for fees and deposits, so the attack's cost grows linearly with its size. Unsigned extrinsics stay
disallowed: the runtime has no `ValidateUnsigned`, and this ADR adds none.

### 5. Who pays what

| Signer | Pays | Free |
|---|---|---|
| Tenant | fees for `schedule_workload` and `request_completion`; the scheduling deposit (refunded); escrow funding (ADR-029) | nothing |
| Provider (Agent) | fees for registration, offers, `set_encryption_key`; the key deposit (refunded) | successful duties (§2) |
| Network Validator | fees for registration and non-duty calls | successful duties (§2) |
| Bridge (custodial path, ADR-045 §1) | fees for every call it relays, like any signer | nothing |
| Relayer of a signed extrinsic | nothing: the signer pays | — |

The bridge paying fees makes the custodial path's cost visible. Its account must be funded, as it
already is at genesis on the local testnet.

### 6. Parameters, units, and what this ADR does not price

- **This ADR fixes the mechanism, not the numbers.** Base fee, per-byte fee, per-weight fee, deposit
  sizes and `MaxPendingPerConsumer` are runtime constants set at implementation, chosen so that a
  normal tenant workflow costs a small fraction of `MinProviderStake`, and documented in the runtime
  next to the existing economic constants.
- **The unit is too coarse.** With `ExistentialDeposit = 1` and stakes of `1_000`, the smallest
  possible fee is 0.1% of a stake. Before a public network, the chain should be **redenominated**
  (more decimal places per unit). That is a separate change touching every economic constant and
  genesis balance, and it is named here as a prerequisite for public launch, not designed here.
- **Changing parameters** is a runtime upgrade, which ADR-041 (once accepted) puts under governance
  with a timelock.
- **Token economics** (issuance, market value, pricing in fiat) stay out of scope, as in ADR-030.

### 7. Rollout and rollback (ADR-012 §7)

1. **Fee-neutral wiring.** `pallet-transaction-payment` replaces `ChargeTip` with every fee parameter
   set to zero. The chain behaves as today, tip priority included. This step only proves the
   integration.
2. **Fees on, on the local testnet.** Parameters set, bridge, provider and validator accounts
   funded, §2 refunds and §3 deposits active.
3. **Public network.** Only after step 2 has run for one release without incident, and after
   redenomination (§6). This is what unlocks ADR-044's pull mode and ADR-045's tenant-signed
   submission on a public network.

**Rollback** sets the fee parameters back to zero with a runtime upgrade. Deposits already held are
released by their normal lifecycle.

## Threat model

| Threat | Effect | Mitigation |
|---|---|---|
| One account fills every block | Denial of service | Fees scale with weight and length; priority by tip and fee |
| Many accounts (Sybil) | Same, spread out | Every account needs funds for fees and deposits; cost is linear in the attack size |
| Storage growth from lease requests | Bloat | Refundable deposit per request; `MaxPendingPerConsumer` |
| Free duties abused | Spam at no cost | Refund only on first success and only for the named party; failed or duplicate duties pay |
| Honest provider or validator runs out of float | Duties stop, rewards and confirmations missed | Degraded state reported below a threshold; refunds keep the float stable in normal operation |
| Spam to enrich someone | Incentive to spam | Fees are burned, nobody earns from them |
| Deposits confused with bonds or escrow | Role-guard errors (ADR-036 §5) | Dedicated hold reason, never `reserve` |
| Fee parameters changed abruptly | Users priced out | Runtime upgrade under ADR-041's timelocked governance |

## Tests required

1. **Wire compatibility**: an extrinsic signed by today's Go `signCall` (same `extra` bytes) is valid
   after the switch, apart from the `transaction_version` bump.
2. **Fee-neutral step**: with zero parameters, every existing runtime and E2E test passes unchanged;
   a higher tip still wins priority.
3. **Fees**: an unfunded account's extrinsic is rejected at validation; a funded account pays base +
   length + weight; fees and tips are burned (total issuance decreases by the fee).
4. **Duty refunds**: a first valid `confirm_deployed_by_provider`, an answer to an open challenge,
   and an accepted validator proof are free; a duplicate confirmation, a confirmation by another
   account, a heartbeat beyond the refunded rate, and a proof outside the validator's round all pay.
5. **Deposits**: `schedule_workload` holds the deposit under its hold reason; it is released at
   completion, expiry and abandonment; ADR-036 §5's guard is unaffected by held deposits.
6. **Bound**: the request above `MaxPendingPerConsumer` for one account is rejected; another account
   is unaffected.
7. **Load**: under a spam load from many funded accounts, a tenant paying a normal fee still gets its
   `schedule_workload` included within a bounded number of blocks.

## Out of scope

- Redenomination of the native unit (named prerequisite, separate change).
- Token economics, issuance, fiat pricing.
- A dynamic fee multiplier.
- Sending fees to block authors or to the treasury.
- ADR-030's protocol fee, which is unchanged.

## Consequences

- ADR-032's `ChargeTip` is replaced; its priority behaviour and wire format are kept, and its
  feeless assumption is superseded.
- Every signer needs a funded account: tenants, providers, validators and the bridge.
- The runtime gains `pallet-transaction-payment` and its first `HoldReason`.
- ADR-044's pull mode and ADR-045's tenant-signed submission may open on a public network once §7's
  step 3 is reached.
- ADR-038's weight-exhaustion mitigation now has the fee half it assumed.

## Open questions for the accepting reviewer

1. **Burn fees** (§1), or pay them to block authors or to the treasury?
2. **Free duties on success** (§2): are the listed duties the right set?
3. **`MaxPendingPerConsumer = 16`** (§4)?
4. **Redenomination before public launch** (§6): agree it is a prerequisite, to be designed separately?

## Verification

Read for this document: ADR-043, ADR-044, ADR-045 (full); ADR-032 §1–§5; ADR-030's section list
and §3. Checked against source: `blockchain/runtime/src/lib.rs:82,130-141,204,254,320-321,755`;
`blockchain/pallets/network-validator/src/lib.rs:575`;
`blockchain/pallets/escrow/src/lib.rs:29,97,297,980`;
`blockchain/pallets/availability/src/lib.rs:237-238,251-257,298-303,334`;
`blockchain/pallets/reputation/src/lib.rs:159-164`.

## Amendment 1 (2026-12-22): validator evidence and round closing

**Status:** Accepted by Florian, 2026-12-22.

§2 lists `submit_proof` and `submit_score` as the validator duties. A validator also pays for
`submit_evidence` and `close_round`, which are the bulk of its work: on a local chain with three
validator daemons and one scored provider, each validator spent about 65 fee units per round before
duplicate closes were stopped, and about 18 after.

Both calls are now free when they succeed **and the scored account holds a provider bond**. A call
that fails or repeats a record keeps its fee. The bond condition is needed because both calls accept
any account as `provider`: without it, a validator could write evidence about invented accounts at no
cost. With it, the free work per round is bounded by the bonded providers, the five score dimensions
and the assigned committee, since each validator submits once per dimension and a round closes once.

No call encoding changes. Rollback is a runtime upgrade that returns the two calls to `Pays::Yes`.

## Amendment 2 (2026-12-24): the duties as they stand

**Status:** Accepted 2026-12-24, decided by the coordinator under Florian's delegation for technical ADRs. It restates which
calls are free today; no fee and no runtime rule changes.

ADR-047 §3 removed `submit_response` with the challenges it answered, its Amendment 6 removes
`submit_proof`, and `submit_score` became `submit_evidence` and `close_round`. This table replaces the one in §2:

| Duty | Signer | Refunded when |
|---|---|---|
| `confirm_deployed_by_provider` | the lease's provider | it records the first confirmation of that lease |
| `abandon_unstarted_lease` (the Phase B failure report) | anyone; the Agent does it for its own leases | it releases a lease with no confirmation after `DeploymentTimeout`, which happens once per lease |
| `submit_heartbeat` | a registered provider | none was refunded to it in the last `HeartbeatRefundInterval` blocks |
| `submit_evidence` | an active Network Validator on the round's committee | it is accepted, and the scored provider holds a bond (Amendment 1) |
| `close_round` | an active Network Validator | it closes the round, and the scored provider holds a bond (Amendment 1) |

A duty that is refused, or repeats one already recorded, keeps its fee.
`blockchain/runtime/src/tests/duties.rs` runs each row through the fee extension and checks what the
signer's balance lost: nothing the first time, the fee for each refusal and repeat.

## Amendment 3 (2026-12-26): the price of an order

**Status:** Accepted by the project owner, 2026-12-30.

A fee is what §1 says: 1 unit for the base, 1 unit per 100 bytes, and 1 unit plus 1 unit per millisecond of the
declared execution time. The multiplier is one in every block. The heaviest call of a tenant is `schedule_workload`,
which reads every schedulable provider. It is declared for `MaxSchedulableProviders` (1,024), so that a block never
holds more work than it can do.

**An order pays for the providers it read.** `schedule_workload` and `schedule_replica_group` return the weight of the
candidates they really scanned, and the chain gives back the rest of the fee in the same block. A refused order pays
the same way, since it did the same work. A replay scans nothing and pays for nothing but itself. An order sent through
`act_as` is treated alike.

| Call | Fee |
|---|---|
| `schedule_workload`, two locators, 3 providers listed | 9 |
| the same, 100 providers listed | 28 |
| the same, 1,024 providers listed (the bound) | 210 |
| `fund_escrow` | 6 |
| `request_completion` | 6 |
| a transfer | 4 |
| `governance.vote` | 19 |
| `close_round`, refused or repeated | 14 |
| `submit_evidence`, refused | 5 |

A validator's first valid evidence for a round, and the first closing of a round, stay free.

About one unit is added for every five providers listed. An order, its escrow and its stop cost 21 units together on a
small network, 2% of `MinProviderStake`, which is the small fraction §6 asks for.

**The bound has to be free at signing.** The fee is withdrawn before the call runs, from the key that signs. The
deposit is held on the account the order belongs to. So an order needs 211 units free on the signing key, even if it
costs 9, and its deposit free on the account. A group of eight replicas needs 590 and its deposits. Until its first key
change an account signs with its own key, and one balance covers both. After one, the new key has to hold the fee
itself. `sdk/vectors/order-fees.json` holds these figures. The runtime's tests compute them from the calls, and
`tenantctl` checks the account's balance against them before it signs. It also stops signing again for an order that is
already placed, so a rerun needs no free balance.

**A new key gets 250 units** from its account when it takes over (`RotationFloat`), or what is there. It covers the 211
of an order, so a customer can place one right after a key change. A group needs more, and each call uses some of it:
the customer tops the key up from the account, with a transfer through `act_as`.

**Refused:** charging the bound. Every order would cost 210 units, more than many leases, for work the chain did not do.

`MaxSchedulableProviders` stays as it is. Lowering it would lower the amount needed at signing, but it also limits how many
providers the network can list.

The Provider Agent's own limits still hold: each call it sends costs less than the 20 units under which it reports a
low balance, and a partial statement costs no more than the 10 units it must collect to be sent.

No call encoding changes and no migration runs. Rollback is a runtime upgrade that charges the declared weight.

**Tests** (`blockchain/runtime/src/tests/fees.rs`): the multiplier after each block and the fee of a weight; each price
of the table, read from the fee event of a call the executive applied; an order and a group at several candidate counts,
refused, replayed, and through a rotated key; an order by a new key that holds only what the rotation gave it; the
balance needed at signing, to the unit.
