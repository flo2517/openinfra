# Gateway public listener: plan (text only)

Status: a plan, not a change. No public port is opened by code, defaults or tests. Opening a
listener on a real host is the owner's own decision, and nothing here is switched on. The
gateway listens on loopback only, and refuses any other listen address at start.

The listener has two halves: the route listener that carries visitor connections, and the
listener that reads the server name of each hello before it routes it. Both must meet the
rules below before the owner opens them.

## 1. Cut and registration (both halves)

- A route that is cut must close every connection of its lease, including one accepted between
  the moment the route returns and the moment the connection is registered. Register the
  connection under the same lock that the cut takes, or check the cut again after registering.
- With a shared name, a cut of one lease must cut only that lease's connections. The cut takes
  the lease as well as the name, so a shared name stays served for its other leases.

## 2. Limits on the server-name listener

- Rate per source address and rate in total, for new hellos.
- A cap per /48 for hellos and for open connections, and a cap per name.
- Eight pending hellos per source against 128 in total, each held for at most five seconds.
- When the total is full, the oldest pending hello of any source is dropped, so a new visitor
  is not refused because others fill the slots. This is a proposal; it needs review.
- A hello with more than one server-name extension or host-name entry is refused.

## 3. Source address

- Every limit is keyed on the visitor's source address. The listener must see that address.
- Behind a container's userland proxy, a NAT or a proxy, all visitors look like one source. The
  start check refuses a public listen address inside a bridged container, and the operator's
  guide says so.
- The address is never read from a header or a PROXY line.

## 4. Failures

- A panic in one connection is recovered in that connection, which is closed and counted. One
  crafted hello must not end the process.
- At start the process checks its open-file limit. It refuses to start when the limit is below
  twice the connection cap plus a margin.

## 5. Operator controls

- A local list of refused names and refused accounts, read again without a restart. Adding a
  name closes its open connections at once.
- A public address answers only for what it carries; the list is the way to take one site down.

## 6. Several customers on one port (open question)

Today one process serves one customer's group and one name (one consumer, one commitment, one
server name). Sharing port 443 between customers needs new code. Two options:

- Option A: one process per customer, each on its own public port. Simple to reason about, but
  every customer needs a public port, which is the owner's decision each time.
- Option B: one process and one public port for all customers, routed by server name, with caps
  per customer, a probe budget per group (4 seconds per group, so one customer's slow endpoints
  do not delay the others), and the same per-name cap as above.

Recommendation: option B. It keeps one public port, and the per-customer caps and probe budgets
are where the isolation comes from. Option A is the fallback if the caps cannot be shown to hold.

## 7. What the owner must decide

- Whether any listener opens on a real host, and on which address. Nothing here decides it.
- Option A or B for several customers.
