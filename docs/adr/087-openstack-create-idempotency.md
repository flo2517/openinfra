# ADR-087: Idempotency keys for OpenStack-style creates

Status: Proposed

## Context

A client that loses the answer to a create does not know whether the create happened, so it repeats it. Today the
OpenStack-style API creates again: `create server` makes a second workload (and a second charge), and `create volume`
makes a second volume (and a second storage reservation). The dashboard's workload submit already has an idempotent
form (`request_id`, the dashboard change merged as #1815).

## Decision

1. Each creating call of the OpenStack-style API accepts an optional `Idempotency-Key` header, a UUID.
2. With a key, the first call creates the resource. A repeat with the same key and the same request returns the first
   answer and takes no new quota or charge. The same key with another request is refused with 409.
3. The key is scoped to the caller's project. Another project's key names another resource.
4. Without a key, each call creates a new resource, as today. A key that is not a UUID is refused with 400.
5. Concurrent calls with the same key make one resource. Both get the same answer.

## Consequences

- Server creation (Nova) uses the workload layer's existing request-id check for the deploy order, and compares the
  server's name, flavor and metadata itself, because those are not part of the order.
- Volume creation (Cinder) keeps its key rows in `cinder_create_keys` (migration 000049), written in the same
  transaction as the volume, so a repeat waits for the first create and then finds its row.
- Creating calls that do not reserve capacity or charge (networks, subnets, ports, security groups and rules, images)
  are not covered by this ADR. Each of them makes a durable row that a repeat duplicates; they need the same rule in
  their own change if a client is expected to repeat them.

## Tests required

- A repeat with the same key returns the first answer and takes no quota (server and volume).
- The same key with another request is refused and creates nothing (server and volume).
- Concurrent creates with one key make one resource (server and volume, on PostgreSQL).
- A create with no key creates each time; a key that is not a UUID is refused.
