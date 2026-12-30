# ADR-081: Paying for storage

## Status

Accepted in its principle by the repository owner (2026-12-22): **the tenant pays in advance, and a
provider is paid for a day only if it proves it still has the data**. The other terms below (price unit,
reserved space, ending early, deposits) are Proposed and can change before the code.

Settles gate G7 of ADR-055 for objects. Depends on ADR-080, which supplies the proof. **Nothing is charged
before ADR-080 works.** Refs #58.

## In plain words

A tenant who wants files kept pays for the whole period at the start. The money is held by the network, not
given to the provider. Each day, a provider whose machine passed the automatic checks earns that day's
share. A day without proof is not paid: that money goes back to the tenant.

Example: **10 GB kept 30 days, in 3 copies on 3 different machines**, at an illustrative price of **1 token
per GB per day for one copy** (each provider agrees its own price).

| | Tokens |
|---|---|
| Held at the start | 900 (300 for each machine) |
| A healthy machine earns | 10 a day, 300 in all |
| A machine that loses the files | nothing from the day it fails a check; the rest goes back |

The checks are samples. They catch a machine that lost everything, not always one that lost a small part
(ADR-080). Tokens on a test network are worth nothing, and a public token needs a legal review first
(ADR-059).

## Context

ADR-059: one currency (OINF, no decimals), price set by each provider, 0 % protocol fee at launch, and no
public price field on offers before an economic simulation. ADR-029 gives escrow for leases, with the price
agreed at funding time. Storage is not a lease, so it needs its own record.

Tenant logs (ADR-053) will use the same space on the same nodes, so they are priced the same way.

## Decision

### 1. A prepaid deal per node

1. The tenant opens a deal with a node: space, price, number of days. The money is held.
2. The node accepts.
3. The node claims the elapsed, proven days when it wants (weekly is enough).
4. Days that are not proven return to the tenant, at claim or at the end.

### 2. What is paid

A day is a chain day (ADR-080 §4). A day of a deal is **paid** when, for that node:

- at least one challenge window round of the day is recorded as passed, and
- no round of the day is recorded as failed,

once the dispute period of the day's rounds is over. Otherwise it returns to the tenant. No proof, no pay:
this includes a day on which no window fell (about 1 day in 4000), a day on which too few validators
answered, and a day on which validators abstained because their listener had no room for the node (such a
round is neither passed nor failed). The node bears that risk.

The owner decided on 2026-12-24 (ADR-080): a node has **90 days** to claim a day, after which the money
returns to the tenant, and nothing is paid before **at least 5 validators run by 5 different people**.

### 3. Terms (Proposed)

- **What is billed is reserved space**, not bytes used: "20 GB on this node". Constant small writes, such as
  logs, then need no metering and leave nothing to argue about. A write limit given to an Agent counts
  inside this space.
- **The price is agreed in the deal** between the tenant and the node, both signing, as a whole number of
  tokens per GB per day. No price list on chain.
- The tenant may end a deal early and gets the unused days back, less one day.
- Protocol fee 0 %. Downloads are not billed in this version.
- The record holds the usual refundable deposit (ADR-046 §3).
- Whether a failed challenge also costs part of the node's bond is **open** (ADR-080 §6). It would be burned,
  not given to the tenant.

### 4. Worked example

10 GB, 3 copies, 30 days, price 1:

| Step | Tokens |
|---|---|
| Held at the start: 3 nodes x 10 GB x 30 days x 1 | 900 |
| Each healthy node earns | 300 |
| Refundable record deposit, per node | 10 |
| Transaction fees | a few tokens per call: one deal per node, one claim a week |

If node 2 loses the files on day 10 and the tenant moves the copy on day 11: node 2 earns 90 (days 1 to
9), 210 return to the tenant, and a new node is paid 200 for days 11 to 30. The tenant spends 890 in all and
has only two good copies until the move.

Logs on top, 1 GB reserved in 3 copies for 30 days: 90 more, 990 in all.

## Conditions before any storage pay

Decided by the repository owner on 2026-12-24:

1. **A node has 90 days to claim a proven day.** After that it loses the pay and the money returns to the
   tenant.
2. **No storage is paid before there are at least 5 validators held by 5 different people.**

Neither is enforced today: nothing is paid, and the claim and the refund are not built. **The chain cannot
check that validators belong to different people**: an account that bonds can register a validator, and one
person can hold several. A count alone does not meet the second condition.

**Proposed, not decided:** storage pay counts only the ratings of validators that have been admitted to
governance (ADR-049), needs at least 5 of them, and stays off until a governance vote turns it on, after the
people behind those 5 have been checked.

**If one person holds all five,** the count is met and the chain sees nothing wrong. What the proposal puts
in the way is that pay is off: it is asked for only once the repository owner has checked that five different
people hold the seats. A seat is given only to a person checked the same way, because whoever holds most of
the seats also wins that vote.

This has to be settled before any storage pay (issue #1355).

## Consequences

- Runtime change in `pallet-storage`: deals, claims, proven days. It waits its turn behind the runtime work
  already queued, after ADR-080.
- The client gains commands to open, extend and end a deal.
- Retention is promised only for a paid deal under challenge, and only as far as ADR-080 proves it.
- The proof is per node: it samples every tenant of the node, but a small loss can be paid for (ADR-080).
- Only what a node has committed is challenged. Space holding objects in the old form (one ciphertext for
  three holders) is paid for but not checked until they are migrated.
- A mistake in the price cannot be changed during a deal.

## Tests required

- held, claimed, refunded and deposit amounts add up to the funding, for every path;
- a day with no passing round, or with a failed one, is paid to nobody but the tenant;
- an upheld dispute turns a failed day back into a proven one;
- a claim cannot take a future day, a day still open to dispute, or the same day twice;
- ending early returns the unused days less one.

## Alternatives rejected

- **A balance that drains.** A node is only sure of what is in the balance, and a forgotten top-up destroys
  data.
- **No payment.** A node has no reason to keep files and nothing can be promised. It is the state until this
  is built.
