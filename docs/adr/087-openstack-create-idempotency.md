# ADR-087: Idempotency keys for OpenStack-style creates

Status: Accepted (coordinator, under Florian's delegation of 30 Dec 22:15 UTC)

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
- The other creates (networks, subnets, ports, security groups, rules, images) use one shared key table,
  `openstack_create_keys` (migration 000050), through `internal/openstackapi/createkey`. Each keyed create runs its
  insert in the same transaction as its key row. The same request hash rule applies: the fields a client sends, not
  the ids minted per call.

## How long a key is kept

A key is kept for as long as the resource it named exists, with no time limit: a repeat after a long delay still
returns the first answer. A repeat after the resource was deleted is refused with 409, except for a server: a deleted
resource is not an answer to a create. Volume keys are rows in `cinder_create_keys`; server keys are the derived workload and its
server record. Neither is removed by this change. Removing a key with its resource (after the owner's erase of that
resource) is not implemented yet; until it is, the table only grows with creates, and no key expires.

## Tests required

- A repeat with the same key returns the first answer and takes no quota (server and volume).
- The same key with another request is refused and creates nothing (server and volume).
- Concurrent creates with one key make one resource (server and volume, on PostgreSQL).
- A create with no key creates each time; a key that is not a UUID is refused.
