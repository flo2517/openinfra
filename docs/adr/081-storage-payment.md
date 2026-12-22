# ADR-081: Paying for storage

## Status

Proposed (2026-12-22). Local draft, not published. Settles gate G7 of ADR-055 for objects. **The owner
decides: this is about money.** Refs #58.

## In plain words

Today storing files costs nothing and nobody promises to keep them. The question is how a tenant pays the
machines that hold their files.

Example used below: **10 GB kept 30 days, in 3 copies on 3 different machines.** The price is an
illustration (each provider would set their own): **1 token per GB per day for one copy**.

| Option | The tenant pays | If a machine loses the files on day 10 | Risk |
|---|---|---|---|
| **A. Paid in advance, released day by day** (recommended) | 900 tokens up front, 300 reserved for each machine; a machine earns 10 a day | It is not paid for the days it failed; that money goes back to the tenant, who moves the copy | The money is locked for the period |
| B. A balance that drains | Whatever they top up; 30 a day leaves the balance | Same, the failed days are not taken | If the balance runs out and nobody notices, the files are deleted |
| C. Free while the network is a test | 0 | Nothing to refund | Machines have no reason to keep files; nothing is promised |

**Recommendation: A**, and nothing is charged until the automatic checks of ADR-080 exist, because
without them nobody can tell whether a machine still has the files.

Tokens on a test network are worth nothing. A public token needs a legal review first (ADR-059).

## Context

ADR-059: one currency (OINF, no decimals), price set by each provider, 0 % protocol fee at launch, and no
public price field on offers before an economic simulation. ADR-029 gives escrow for leases, with the price
agreed at funding time. Storage is not a lease, so it needs its own record.

Tenant logs (ADR-053) will use the same space on the same nodes, so they are priced the same way.

## Common rules (A and B)

- **What is billed is reserved space**, not bytes used: "20 GB on this node". Constant small writes, such as
  logs, then need no metering and leave nothing to argue about. A write limit given to an Agent counts
  inside this space.
- **The price is agreed in the deal** between the tenant and the node, both signing, as a whole number of
  tokens per GB per day. No price list on chain.
- **A day is not paid** if a `Storage` round of that day closed under the breach threshold with at least 4
  validator submissions and was not overturned. Anyone can point the chain at that round after its dispute
  window; the chain reads one record.
- Only what a node has committed is challenged (ADR-080). Space holding objects in the old form is paid
  for but not checked until they are migrated.
- Protocol fee 0 %. Downloads are not billed in this version.
- The burned penalty on the node's bond (ADR-080 §6) is separate and does not go to the tenant.

## Option A: prepaid deal, released by day

1. The tenant opens a deal with each node: space, price, number of days. The money is held.
2. The node accepts.
3. The node claims the elapsed, unfailed days when it wants (weekly is enough).
4. Failed days return to the tenant at claim or at the end. The tenant may end early and gets the unused
   days back, less one day.

Worked example, 10 GB, 3 copies, 30 days, price 1:

| Step | Tokens |
|---|---|
| Held at the start: 3 nodes x 10 GB x 30 days x 1 | 900 |
| Each healthy node earns | 300 |
| Refundable record deposit, per node | 10 |
| Transaction fees | a few tokens per call: one deal per node, one claim a week |

If node 2 loses the files on day 10 and the tenant moves the copy on day 11: node 2 earns 90 (days 1 to
9), 210 return to the tenant, a new node is paid 200 for days 11 to 30. The tenant spends 890 in total and
has only two good copies until the move. Node 2 also loses 150 of its bond.

Logs on top, 1 GB reserved in 3 copies for 30 days: 90 more, 990 in total.

## Option B: running balance

The tenant keeps a balance. Each node's 10 tokens a day are computed from it when the node claims. No end
date. When the balance is empty the deal stops after a 7 day grace period, then the node may delete.

Same example: 900 tokens cover exactly 30 days. With 600 deposited, the balance is empty after day 20 and
the files may be deleted after day 27.

Fewer transactions and no renewal, but a node is only sure of what is in the balance, and a forgotten
top-up destroys data.

## Option C: no payment on the test network

Nodes keep serving the tenants their operators list, as today. Cost of the example: 0. Nothing new to
build. Providers gain only reputation, and no retention can be promised. This is where we are.

## Why A

The tenant knows the total in advance, the node knows it will be paid if it does its job, and no data is
deleted because of an empty balance. It follows the escrow model the project already has.

## Consequences

- Runtime change in `pallet-storage`: deals, claims, failed days. It queues behind the current runtime
  work, after ADR-080.
- The client gains commands to open, extend and end a deal.
- Retention is promised only for a paid deal under challenge, and only as far as ADR-080 proves it.
- A mistake in the price cannot be changed during a deal.

## Tests required

- held, claimed, refunded and deposit amounts add up to the funding, for every path;
- a failed day is paid to nobody but the tenant; a disputed round that is overturned is paid;
- a claim cannot take a future day or the same day twice;
- ending early returns the unused days less one.

## Open for the owner

1. A, B or C?
2. If A: is one day's notice right when the tenant ends early?
