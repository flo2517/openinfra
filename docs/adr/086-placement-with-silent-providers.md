# ADR-086: Placement when a provider is silent

**Question for the owner.** Should a provider that no longer answers get new work last, and should a tenant whose
workload does not start within 10 minutes be able to ask for another provider, for about 210 units per retry?
**Recommendation: yes to both.** Providers pay nothing, a normal placement costs the same as today, and the
tenant pays only when a placement failed.

## Status

Proposed, 2026-12-24. Docs only: nothing is coded before the owner decides, because this changes who gets
work and what a retry costs the tenant. Refs #50, #62. Extends ADR-038 (on-chain placement) and ADR-045
Amendment 7 (the tenant cancels a lease that has not started).

## Context

The chain places a workload by reading offers (ADR-038 §3). An offer has no end. A provider that is switched
off without removing its offer stays a candidate, and since its capacity is free it often scores best.

This was seen on 24 December 2026: with on-chain scheduling on, end-to-end suite 00 failed because the chain
chose a provider that had joined and published an offer, but whose Agent was not running.

Two tests in the runtime (version 42) show the limits of what exists:

- A provider whose availability score is 0 is still chosen. The score only lowers its rank.
- After a cancelled lease, the same request returns the old decision and places nothing. A request with a new
  hash goes to the same silent provider again.

Today the tenant waits 200 blocks (10 minutes) to cancel with its whole deposit back, or 4,096 blocks (3.4
hours) for the abandonment. Then it meets the same provider.

A chain cannot see that a machine is off. It can use three signs: the provider stopped writing, the validators
got no answer, or the lease did not start.

## Options

Costs are the runtime's own `compute_fee` at version 42, for a signed extrinsic. There are 28,800 blocks a day.
For scale, a provider's minimum bond is 1,000 units.

| Call | Fee, units |
|---|---|
| `announce_offer` (32 bytes of capabilities) | 5 |
| `submit_heartbeat` | 4, returned (one per 5 blocks) |
| `schedule_workload` | 207 |
| `cancel_unstarted_lease` | 5 |

### A. Offers that expire unless renewed

| Renewal | Silent provider leaves after | Provider pays per day | Transactions per day, 1,024 providers |
|---|---|---|---|
| every 100 blocks (5 min) | 10 min | 1,440 units | 294,912 |
| every hour | 2 h | 120 units | 24,576 |
| every 12 hours | 24 h | 10 units | 2,048 |
| every 100 blocks, fee returned like a heartbeat | 10 min | 0 | 294,912 |

- Paid renewal at a useful speed costs a provider more than its whole bond every day.
- With the fee returned it costs the provider nothing, but the chain carries about 10 more transactions in
  every block, about 32 MB a day, for ever.
- If the sign is read from `LastHeartbeat`, each candidate costs one more read, and the fee of
  `schedule_workload` goes from 207 to 233. An end block inside the offer adds no read, but changes its layout.
- It proves only that the Agent can reach the chain. A provider that refuses or cannot serve workloads renews
  as well as any other.
- The Agent gets a new regular chain write, so ADR-044 needs an amendment.

### B. The placement uses the validators' last result

Validators already test every live provider in each round of 100 blocks. A provider that gives no answer is
scored 0. When the round closes, the median becomes its availability in `ReputationVectors`.

- Cost per provider per day: 0. No new transaction, and nothing new for validators: the rounds run today and
  their fees are returned.
- The scan already reads this value for every candidate, so `schedule_workload` stays at 207 units.
- A silent provider is seen once the round it missed has closed: 5 to 10 minutes, plus the closing turn.
- It comes back by itself, one round after it answers again.
- It tests the Agent itself, not only its link to the chain.
- It does nothing without a working validator quorum, for a provider not scored yet, or for a provider that
  answers validators but does not deploy.

### C. A new placement when the lease does not start

After 200 blocks without activation, the tenant asks for another provider.

- Cost per provider per day: 0.
- Cost for the tenant: only when a placement fails. With today's calls, 5 + 207 = 212 units. As one call,
  about 210. The deposit is returned in full.
- It needs no validator, and also covers a provider that answers but does not start the lease.
- It does not cover a provider that activates the lease and deploys nothing. The provider activates its own
  lease, and an active lease can be neither cancelled nor replaced. See the threat model.
- It is slow: 10 minutes for each silent provider met.
- With today's calls alone it does not work, because the chain chooses the same provider again.

### Comparison

| | A, 5 min, paid | A, 5 min, returned | B | C |
|---|---|---|---|---|
| Provider, per day | 1,440 units | 0 | 0 | 0 |
| Chain, per day (1,024 providers) | 294,912 transactions | 294,912 transactions | none | only failed placements |
| Tenant, per normal placement | 207 units | 207 to 233 units | 207 units | 207 units |
| Delay after the provider goes silent | 10 min | 10 min | 5 to 10 min | 10 min per attempt |
| Sees a provider that never activates the lease | no | no | no | yes |
| Sees a provider that activates and deploys nothing | no | no | no | no |
| Works without validators | yes | yes | no | yes |

## Decision (proposed)

**B and C together. Not A.** B avoids most bad placements at no cost. C repairs the ones that remain. A costs
the most and shows the least.

### 1. B: a silent provider is placed last

1. A candidate whose availability is below 50 % comes after every other candidate, whatever its score. This is
   the threshold ADR-036 already uses for a breach (`AvailabilityBreachThresholdBps`).
2. It is placed last, not removed. It is chosen only when nobody else fits. Scores stay as they were when
   rounds stop closing, so removal could leave the network with no provider at all.
3. A provider without a score has the default of 50 %, and is not placed last. A new provider can get work.
4. The order inside each of the two groups does not change. The rule is the same for replica groups.
5. The Go ranking and the shared parity vectors (ADR-038 §7) get the same rule. The off-chain path has no
   on-chain score for some providers: those count as not scored.

### 2. C: `replace_unstarted_lease`

A new signed call in `pallet-scheduling`, with the old lease and the same arguments as `schedule_workload`.

1. Accepted from the lease's own consumer, for a lease that is `Created`, has no deploy confirmation, and was
   scheduled at least `CancelFeeWindow` (200) blocks ago. Before that, only the cancel exists, with its fee.
2. In one dispatch, it ends the old lease exactly as a cancel does, then places the same workload hash again.
   If no provider fits, everything is undone and the old lease stays.
3. The providers already tried for this hash are left out. The chain keeps this list itself, three at most, so
   the caller cannot choose which providers to leave out. After the third the call is refused and the tenant
   cancels. The list is removed when the lease starts or ends for good. A replacement also ends the old lease,
   and that end keeps the list: otherwise the same provider would come back.
4. The workload's hash, and so its specification, does not change. The tenant seals it again for the new
   provider, under the new lease number.
5. An escrow on the old lease is returned to its payer by the cancel. The tenant funds the new lease.
6. A replica of a group is refused in this version. It would have to avoid the other replicas' providers, and
   the group's record names its leases for good.

Who sends it: the tenant's client (`tenantctl`, the SDK) for the tenant's own leases, and the Control Plane for
its own. Nobody else can, because the specification has to be sealed again. The Agent writes nothing new.

### 3. What goes into the runtime version after 43

- The placement order of §1. No storage change.
- The call of §2, its event, and the list of tried providers. No migration: the list starts empty.
- `spec_version` and `transaction_version` each go up by one, as for every new call.
- A measured weight for the new call, declared at the bound of 1,024 candidates like `schedule_workload`.
- The usual readers: the tenant call decoders in Go and Rust, the SDK metadata, and the console.

After it, without a runtime change: `tenantctl` and the Control Plane use the call by themselves. #877
(on-chain scheduling on by default) can then be tried again with suite 00.

## Consequences

- With validators, a provider that goes silent stops getting new work within about 10 minutes, for as long as
  another one fits. Without them, a tenant waits 10 minutes for each silent provider, three at most.
- A provider that was off by mistake loses rank until the next round, not its registration or its bond. The
  slashing rules of ADR-036 do not change.
- Workloads already running on a provider that goes silent are not moved. That is #62.

## Threat model

- **A provider that activates the lease and deploys nothing.** Neither B nor C sees it: it may answer the
  validators, and the lease has started. Three existing rules limit what it gains. It is paid only on the usage
  it signs, and the tenant can dispute the escrow. The tenant can end the lease with `request_completion` and
  ask again with a new hash. If it does not answer the validators' checks either, it falls below 50 % and is
  placed last. What stays open: the tenant has to notice it, and a new request may reach the same provider.
- **A provider at 0 that registers again.** A new account has the default of 50 %, so it is no longer placed
  last. A new bond is the only cost. The rule sorts out failures, not a provider that is ready to pay a bond
  each time.
- **Rounds that stop closing.** A provider last scored 0 stays last until a round closes, even if it answers
  again. It is still chosen when nobody else fits.
- **Validators who agree to score an honest provider 0.** They could already lower its rank. They can now put
  it last. The committee is drawn for each round, the median needs a majority of those who submitted, and the
  round can be disputed. Placed last rather than removed limits the effect.
- **A silent provider that disputes its own round.** The previous score counts while the dispute is open. It
  must lock the dispute bond (100 units), and §2 still covers the tenant.
- **A tenant that uses §2 to choose its provider.** Each try costs a fee and 10 minutes, and three is the
  limit. It gets the next best provider, not one it names.
- **A tenant that never delivers the specification, to block capacity.** Unchanged: the deposit, 16 leases
  waiting at most, and the abandonment. A failed start is never held against the provider, because the chain
  cannot tell who failed.
- **The first provider wakes up late.** Its lease is over, so its activation is refused and its Agent stops the
  container, as after a cancel today. For a short time both may hold a copy. The first one may have received the
  sealed specification, secrets included: the client says so, and a careful tenant changes its secrets.

## Tests required

1. A provider below the threshold is chosen only when no other fits, for one workload and for a replica group.
2. A provider without a score is not placed last. One that answers again gets its place back after one round.
3. `schedule_workload` reads nothing more than before (benchmark).
4. The Go ranking and the runtime agree on the new parity vectors.
5. A replacement never returns a provider already tried, and is refused after the third. The test goes through
   the real end of the old lease, not a stand-in.
6. It is refused before 200 blocks, for another account, for a started or confirmed lease, and for a replica.
7. When no provider fits, the old lease, its deposit and its escrow are unchanged.
8. After it: the old capacity is free, the deposit is held once, and the old lease cannot be activated.
9. Suite 00 passes with on-chain scheduling on and a silent provider that has the best offer.

## Out of scope

Moving a running workload (#62), paying for the time lost, removing old offers from storage, and changing what
validators measure.

## Recommendation on the two open points

The security review and the project coordination agree on both. The owner still decides.

1. **Placed last, not left out.** Left out would turn a failure of the validators into a full stop of placement.
2. **Three replacements per workload are enough.** Each one adds 10 minutes, and the tenant can still cancel.
