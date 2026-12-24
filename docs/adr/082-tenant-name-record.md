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

## Amendment 1: the customer's own domain (proposed; no code until accepted)

Status: Proposed. Scope: v4.0 public names. A name the network provides stays a later version (above).
Nothing here opens a listener. The public listener needs its own security read and Florian's go-ahead.

### Decision

1. A public site is named by its full name, `<label>.<domain>`, in a domain the customer controls. The label
   and suffix rules of ADR-069 §5 are unchanged. The full name is in the customer's signed declaration
   (ADR-069 Amendment 2), and is the only name the record may prove.
2. The gateway routes on the name only. It never holds the customer's private key and never reads content.
   TLS ends in the workload (ADR-069 §2).
3. Proof of control is one TXT record per full name, at `_openinfra.<full name>`:

       _openinfra.shop.example.com.  TXT  "v=oi4 h=<hash>"

   `h` is BLAKE2b-256 over the full name, the customer's whole composite key fingerprint (ADR-050), the
   network identifier, and a salt. The salt is in the declaration. The zone shows only `h`, so it does not
   show which account holds the site.
4. There is no signature and no expiry field. The record proves only that the zone's owner published it. The
   declaration remains the customer's signed statement. A record that is removed stops counting when the
   removal is seen (below). The zone owner is the only party that can write the record.
5. Multiple A and AAAA records for a full name are permitted (several gateway addresses). A CNAME at the full
   name or at the record name is refused, by the gateway and by the customer's tool.

### How a gateway checks

- The gateway asks three resolvers from its settings, on different networks, over an authenticated, encrypted
  channel (DNS over TLS or DNS over HTTPS, with the resolver's certificate pinned in settings). The resolvers
  validate DNSSEC themselves. The gateway accepts an answer only with the resolver's authenticated-data flag
  set, or when the parent zone has no DS record, asked over the same channel. The gateway carries no DNSSEC
  validation library.
- A record counts when at least two of the three resolvers give the same `h`, which must match the
  declaration's computed `h`.
- A check runs at declaration, after a restart, and every five minutes per full name. A silent resolver
  (timeout, SERVFAIL, refused) is neither a vote for the record nor for its removal.
- DNS questions are limited per account: a settings value, with a proposed default of 200 questions an hour
  across its names. Above it the account's checks wait, and its routes keep their last agreed state.

### Changes and removals

- Removal: when at least two resolvers answer "no record" (NXDOMAIN or empty), a grace of one hour starts from
  the first such agreed answer. The route is withdrawn when the grace ends. A valid agreed record during the
  grace ends it.
- Holder change: a full name with a current holder is declared for another account only when at least two of
  the three resolvers show that the holder's record is gone. A silent resolver does not block the change, and
  a single resolver cannot make a record look gone.
- Any agreed record that names another account, or a different `h` than the declaration, withdraws the route
  at the next check, without grace.
- A sale: the buyer removes the seller's record. The buyer's zone is the only place to remove it from, so the
  seller's route ends when the removal is seen by two resolvers, plus the grace. A seller whose record is still
  there keeps the route until it is removed.

### Certificates

- The workload obtains and renews its own certificate. The private key and any DNS API token are secrets of the
  workload (ADR-051).
- The gateway does not complete a certificate authority's validation on the customer's behalf. It refuses the
  TLS-ALPN-01 protocol (`acme-tls/1`) and forwards no plain-text port 80 traffic for declared names, so an
  honest gateway cannot be used to obtain a certificate by the TLS-ALPN or HTTP challenge. The gateway reads
  the ALPN list from the ClientHello in the same parse that reads the server name.
- The customer's tool shows a strong warning when the zone's CAA records do not restrict issuance to DNS-01 with
  the customer's account. The gateway never cuts a route for CAA.

### What an attacker could do

- Someone else's domain: needs control of the zone. Not a platform goal.
- A lying resolver: cannot make a record count alone. Two agreeing resolvers are needed, and they must agree
  with the declaration's `h`.
- Two resolvers lying together: the residual. Not covered by this design.
- An old record: counts only while it is published. The seller cannot write the zone; a removed record stops
  counting at the next agreed check and the grace.
- A wildcard: a `*.<domain>` A record routes only declared full names. A wildcard TXT is not a record for any
  declared name, and a declared name must not be a public suffix (a pinned public suffix list in the binary).
- A dangling record: an address left at a gateway routes nothing without a declaration.
- A gateway that keeps a route after withdrawal: the ADR-069 revocation bound; no new bound here.

### Two customers claim one name

Two accounts in one record, a record naming a third account, or a record that matches neither declaration are
refused and the routes withdrawn. There is no first-come rule (ADR-069 §5).

### Tests

- Two agreeing records pass; one alone fails; disagreeing records fail.
- A record for another account, a different `h`, and a wildcard or public-suffix name each fail.
- A CNAME at the full name or the record name is refused.
- Removal: agreed removal starts the grace; a silent resolver does not start it; a holder change needs two
  "gone" answers and is not blocked by one silent resolver.
- A session that offers TLS-ALPN `acme-tls/1` is refused; plain-text port 80 for a declared name is refused.
- The per-account question limit holds the checks and keeps the last agreed state.

### Slices

1. (no network) the check function, the quorum, and the holder-change rule, with fake resolvers and the tests
   above.
2. (loopback) three DNS stubs on 127.0.0.1 behind the same channel interface. A route is refused with one stub
   answering and accepted with two agreeing. Removal withdraws it after a short test grace.
3. Real resolvers over an authenticated channel, one live test on a zone the team controls.
4. The customer guide's checklist, run once.
5. Rate limits with a load test, after these.
