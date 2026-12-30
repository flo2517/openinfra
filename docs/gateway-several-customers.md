# Several customers on one public port

Status: proposed, not in code. Nothing here is in force. Today the gateway process serves one
customer group on its SNI port: `--sni-name` takes one name and the plain route serves one group.
This page is the rule the change must keep before any second customer is routed on the same port.

## What is proposed

- One listener and one gateway process serve every name on the port. A name points at a target:
  the customer group that owns it, with that group's own route state.
- Each customer's limits are its own: live connections per name, and new connections per second
  per name. One customer at its limit does not refuse another customer.
- Each customer's faults are its own: a failed dial, a broken route or a revoked lease affects only
  the connections of that customer's names.
- The listener's shared limits (the total new connections per second, per source, per IPv6 /48 and
  the open-file limit) are set so that a few sources cannot use them up for every customer.
- A name with no target is refused before any dial. There is no fallback to another customer's
  target.
- A take-down of one customer (see `gateway-operator.md`) closes only that customer's connections.
  Other customers on the same port are not touched, and the listener is not restarted.

## Not yet decided

- Which hello to drop when the listener is full and several customers are waiting: the rule that
  drops the oldest hello of the busiest source is kept until a load test shows another is needed.
- A cap per customer on the listener's connection slots, so one customer cannot fill them.
- Refusing a public listener inside a bridged container (see `gateway-operator.md`).

The rules above are the Proposed text. Code follows as its own change, after this text is accepted.
