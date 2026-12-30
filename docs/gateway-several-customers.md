# Several customers on one public port

Status: Accepted (2026-12-30, delegated: the coordinator, under Florian's delegation for PRs). Not in code yet; the code follows as its own change. Today the gateway process serves one
customer group on its SNI port: `--sni-name` takes one name and the plain route serves one group.
This page is the rule the change must keep before any second customer is routed on the same port.

## What is proposed

- One listener and one gateway process serve every name on the port. A name points at a target:
  the customer group that owns it, with that group's own route state.
- A name belongs to one customer. A second customer that asks for a name already served is refused, and the
  first keeps it for as long as its own proof of the name holds. A name that moves to another customer closes its live connections first: no
  connection made for one customer goes on, or is dialled, under another.
- Each customer's limits are its own. The limits per name stay, and a limit per customer covers all
  the customer's names together, on live connections and on new connections per second: a customer
  does not gain room by adding names. One customer at its limit does not refuse another customer.
- The listener's total is larger than the limit per customer by a stated factor, and the open-file
  check at start counts that total. With today's values (64 live connections per name, 256 in total)
  four busy names fill the listener, so they do not fit several customers.
- Each customer's refresh is its own: its own time budget, its own proofs and its own mailbox reads.
  A slow or failing endpoint, or one unreadable lease record, delays or closes that customer's routes
  only. What all of them share is the finalized head: when it is too old, every route closes.
- A route dials only addresses proven under that customer's own leases, also when two customers'
  leases are with the same provider.
- Each customer's faults are its own: a failed dial, a panic while serving one connection,
  a broken route or a revoked lease affects only the connections of that customer's names.
- The listener's shared limits (the total new connections per second, per source, per IPv6 /48 and
  the open-file limit) are set so that a few sources cannot use them up for every customer.
- A name with no target is refused before any dial. There is no fallback to another customer's
  target.
- A take-down of one customer (see `gateway-operator.md`) closes only that customer's connections.
  Other customers on the same port are not touched, and the listener is not restarted.
- Adding or removing a customer does not restart the gateway either. A list of customers that cannot
  be read keeps the last good one, and the log says so.
- A log line or a counter that names one customer goes to the operator only, never to another
  customer or a visitor.

## Not yet decided

- Which hello to drop when the listener is full and several customers are waiting: the rule that
  drops the oldest hello of the busiest source is kept until a load test shows another is needed.
- The value of the limit per customer and of the listener's total: the load test sets them. That there
  is a limit per customer is decided above.
- Refusing a public listener inside a bridged container (see `gateway-operator.md`).

The rules above are the Proposed text. Code follows as its own change, after this text is accepted, with
one test per rule that runs two customers on one listener. The listener stays on loopback.
