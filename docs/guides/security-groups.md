# Security groups: when a provider refuses your order

A security group sets which traffic a workload may send and receive. A provider can enforce one only
if its host has the kernel support for it. A provider that cannot enforce it **refuses the order**
before it starts anything.

## What you see

- The order is not confirmed, so nothing runs and nothing is metered.
- The lease stays unstarted, and its escrow stays with you until you take it back.
- `tenantctl` cannot warn you before you pay: a provider's offer does not yet say whether it can
  enforce security groups. Until it does, a refusal is the way you learn it.

## Getting your money back

Run the stop of that lease as soon as the refusal shows:

```bash
tenantctl stop --wallet <seed> --chain <rpc> --lease-id <n>
```

- **The escrow comes back at once.** The stop returns it together with the deposit.
- **The deposit is burned only if you stop early.** Within the first 200 blocks after the order is
  scheduled (about 10 minutes at 3 seconds a block), the stop burns the base deposit. From block
  (scheduled block + 200) on, the stop returns all of it and burns nothing. Waiting those 10 minutes
  costs you nothing.
- **Do not wait for an abandon.** Anyone may abandon an unconfirmed lease, but only after 4096 blocks
  (about 3 hours 25 minutes). An abandon leaves the escrow to be claimed later, not returned at once.

## Before you order

Ask the provider whether its host enforces security groups. A provider that does not will refuse
any order that includes them.
