# Several customers on one port: the wiring (accepted)

Status: Accepted (2026-12-30, under the project owner's delegation for PRs), after security cleared it at eacc4340.
It sets out how the gateway command must change for the rules in `gateway-several-customers.md`. The code
is not in this document; nothing here opens a public listener, and nothing listens publicly.

## What the command does today

- One group per process. `wire` builds one route builder with one `Group` (the consumer and its
  commitment), one shared head, one declared set and one `Joined` source.
- The gateway serves one route. The SNI listener gets it under one name (`--sni-name`).
- The caller that dials the leases is told the one served consumer (`SetServedConsumer`), and only
  that consumer's leases can be declared.

## What the wiring must do

1. A customer list (see the customer-list change) names each served name and its account. At start,
   each account in the list gets its own route builder and gateway, built from that account's group.
2. The finalized head, the chain reads and the caller are shared by all customers, as the rules
   require. Each customer's time budget, proofs and mailbox reads are its own (rule 3).
3. The listener gets `gatewayFor(account)`, which returns that customer's gateway. Names are set and
   moved through the customer-list apply, which closes a moved name's connections first.
4. The caller's served consumer becomes a set: a lease is declared only for a consumer in the set.
   A lease of an account not in the set is refused, as it is today for the one consumer.
   A lease is declared only by the builder of its own account: customer A's builder refuses a lease
   of customer B, even though B is in the set.
5. An account leaves the set only after its names are closed. Removals and moves are applied first
   and always; an error while building one customer's builder concerns that customer only, so a
   broken customer never keeps a withdrawn name open.

## Open decisions for review

- How the caller's served set is read: from the same customer list, or from a separate file? The
  list is the only place that names a customer, so the proposal is the same list.
- A customer that appears in the list at a restart: its builder is built at start. A customer added
  without a restart needs its builder built at apply time, with the same checks as at start. The
  proposal is: built at apply time, and an error keeps the list in force.
- Rule 3 is per customer. Its timers and its failure modes are each builder's own; a slow proof for
  one customer must not hold another customer's route. This needs a test with two builders.

Code follows as its own change, after this text is accepted.
