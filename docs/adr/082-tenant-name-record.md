# ADR-082: Tenant name record (issue #55)

Status: Proposed, 2026-12-23. Written at the coordinator's request, as a docs-only PR. It changes no code.
Refs #55 (named routes), #54 (gateway nodes, ADR-069), #348 (replica routing, ADR-056).

## Context

ADR-069 gives a tenant's workload a route through a gateway. The route is named by a label and a suffix
derived from the tenant's key (ADR-069 §5, Amendment 2). When the tenant changes where the name should
point (a new workload, a new replica group, a new gateway), it re-signs its declarations, one per gateway,
with a new revision. #55 asks for one name record that the tenant signs once and that follows such a change
without a new declaration to every gateway.

## Decision (proposed)

1. A name record is a small record signed by the tenant's composite key, with: the label, the tenant's
   account, a revision (u64, strictly increasing), and the route target (a replica group commitment, as in
   ADR-038 Amendment 1). It has no expiry of its own; it is bounded by its tenant's leases.
2. The record is stored on chain under the tenant's account and label, written by a signed extrinsic of the
   tenant. A gateway reads it at a finalized block, like the lease reads of ADR-069 §1. A gateway writes nothing.
3. A route change is a new revision of the record. A gateway that reads a higher revision follows it at its
   next refresh. A gateway that cannot read the record keeps its last route only until the revocation bound
   of ADR-069 §6 (two finalized blocks plus one refresh), then withdraws it.
4. A record never names a port or an address. The endpoint still comes from the lease's published record
   (ADR-069 GR1). The record can only point a name at a group the tenant holds leases in.
5. The label rules and the suffix derivation of ADR-069 §5 apply unchanged.

## Consequences

- One signature per change, not one per gateway. Gateways that already hold a declaration follow the record,
  so the declaration still names the gateway (GR6b) and is not replaced by the record.
- The record is a chain write per change. Its fee and its rate limit follow the existing per-account rules;
  nothing is charged until the metering epoch is set (ADR-078).
- Gateways must read one more storage item per name at each refresh. The read is bounded per tenant.

## Open questions

Decided by the coordinator under Florian's delegation of technical choices, 2026-12-23 (the ADR stays Proposed):

1. The record lives on chain (decided). A change must be visible to every gateway at one finalized block, which the declaration channel cannot give.
2. Only the tenant's composite key may change a record (decided). The Control Plane never signs a tenant record (ADR-063).
3. The Control Plane may not write a tenant's name record, so custodial names are out of scope for #55 (decided).

Scope (Florian, 2026-12-24): v4.0 names are the tenant's own domain only, so a name record the network provides is a later version and not part of v4.0.

Still open, for Florian (not decided here):

- The fee and rate limit of a name write (money). Nothing is charged until the metering epoch is set (ADR-078).
- The scope of #55: names routed by gateways only (as this ADR states), or real public DNS too. Public DNS for the name stays out of this ADR (ADR-069 §5, `docs/gateway-public-names.md`).

Runtime: the pallet follows version 39, with the fee as a parameter (coordinator, 2026-12-23).

## Tests required (for the implementing PRs)

- A higher revision is followed at the next refresh; a lower or equal one is refused.
- A record that cannot be read is followed for the bound only, then the route is withdrawn.
- A record never changes the endpoint; a record that names a group without a lease of the tenant is refused.
- The suffix and label rules are unchanged (shared vector with ADR-069 §5).

## Out of scope

Public DNS for the name (ADR-069 §5, `docs/gateway-public-names.md`), payment, and autoscaling (on hold).
