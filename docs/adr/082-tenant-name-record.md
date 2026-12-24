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
4. A record never names a port or an address. The endpoint still comes from the lease's published record.
  The record can only point a name at a group the tenant holds leases in.
5. The label rules and the suffix derivation of ADR-069 §5 apply unchanged.

## Consequences

- One signature per change, not one per gateway. Gateways that already hold a declaration follow the record,
  so the declaration still names the gateway and is not replaced by the record.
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


## Amendment 1: the customer's own domain (accepted; code in slice 1)

Status: Accepted, decided by the coordinator under Florian's delegation of technical ADRs. The choice of the customer's own domain is Florian's, 24 December 2026. Scope: v4.0 public names. A name the network provides stays a later version (above).
Nothing here opens a listener. The public listener needs its own security read and Florian's go-ahead.

### Decision

1. Own-domain names use a new declaration version. It carries the full name and the salt in place of the
   label and the suffix. ADR-069 §3 check 2 is replaced by the record check below, and the label and suffix
   rules of ADR-069 §5 do not apply to these names.
   A full name is lower case, in ASCII form (A-labels), without a final dot, at most 242 bytes (so that the record name fits in 253), with labels of
   at most 63 bytes. A name not in this form is refused, never corrected. The bare domain (`example.com`) is
   allowed.
2. The gateway routes on the name only. It never holds the customer's private key and never reads content.
   TLS ends in the workload (ADR-069 §2).
3. Proof of control is a TXT set at `_openinfra.<full name>`, for example:

       _openinfra.shop.example.com.  TXT  "v=oi4 h=<64 lower-case hex digits>"

   `h` is BLAKE2b-256 over: the tag `openinfra/own-domain-record/v1`; the chain's genesis hash (32 bytes); the
   full name, with its length first (u16); the BLAKE2b-256 of the customer's composite public key (both
   halves); and a salt (32 bytes). The salt is random, one per name, made and kept by the customer's tool. It is
   carried in the declaration. The zone shows only `h`.
4. The TXT set may hold several strings. A record counts for a declaration when one string equals its `h`.
   Other strings are ignored. A string not in the exact form above is ignored, never refused.
5. Several A and AAAA addresses per full name are permitted. A CNAME at the full name or at the record name is
   refused.
6. There is no signature and no expiry field. Only the zone's owner can write the record, and the record is
   read again at every check.

### How a gateway checks

- Three resolvers from the gateway's settings, on different networks, over DNS over TLS or DNS over HTTPS,
   with each resolver's certificate pinned in settings. Each resolver validates DNSSEC. The gateway takes the
   answer of a validating resolver; a bad signature is a SERVFAIL.
- At start, each resolver is checked with a name whose signature is deliberately bad (must fail) and a
  correctly signed name (must have the authenticated-data flag set). A resolver that fails this is not used.
- An answer is agreed when two of the three give the same answer for the gateway's own string: present with the
  same `h`, or absent.
- A check runs at declaration, after a restart, and every five minutes per name.
- Quotas: at most five names per lease; a limit per account and a limit for the gateway as a whole. Checks of
  names already routed have their own share, which new names cannot use. A name is asked once per round,
  however many declarations name it. A new name that fails is asked again after 30 seconds, then the wait
  doubles up to five minutes. A check put off by a limit counts as no agreed answer.

### Routes

The gateway decides each route from what it has agreed:

| What the gateway knows | Route |
|---|---|
| its string is agreed present, and no other declaration is routed on the name | open |
| its string is agreed present, and another declaration is routed on the name and its string is also present | the route in place stays |
| the routed string is agreed absent, and another valid declaration's string is agreed present | the old route closes at once and the new one opens, with no grace |
| the routed string is agreed absent, and no other declaration's string is present | closed one hour after the first such agreed answer |
| no agreed answer | the last agreed state is kept, for 24 hours at most since the last agreed answer, then closed |

The last agreed state and its time are kept on disk. A restart neither opens a route without a check nor
starts a new period.

A string that names another account is not a conflict. Each declaration counts only its own string.

### Sale and account change

- A buyer who takes over a site removes the seller's string from the zone. The seller's route then ends by the
  table above, when the removal is agreed. There is no time limit: the zone's owner can remove the string at
  any moment, and the gateway reads it again every five minutes.
- The customer's tool lists every other `v=oi4` string it finds at the name, and advises removing it.
- While both strings are present, the route in place stays until its string or its declaration goes.

### Certificates

- The workload obtains and renews its own certificate. The private key and any DNS API token are secrets of the
  workload (ADR-051).
- The gateway does not complete a certificate authority's validation on the customer's behalf. It refuses the
  TLS-ALPN-01 protocol (`acme-tls/1`) and forwards no plain-text port 80 traffic for declared names. The
  gateway reads the ALPN list from the ClientHello in the same parse that reads the server name.
- The customer's tool looks up CAA records from the full name upwards (RFC 8659 §3), advises a record at the
  name that restricts issuance to DNS-01 with the customer's account at the certificate authority, and refuses
  to continue by default unless the customer sets an explicit flag. Certificate authorities must honour the two
  parameters (`accounturi`, `validationmethods`, RFC 8657) only from 15 March 2027. The gateway never cuts a
  route for CAA.

### What an attacker could do

- Someone else's domain: needs control of the zone. Not a platform goal.
- A lying resolver: cannot make a route on its own. Two of the three must agree, and the answer must match the
  declaration's `h`.
- Two resolvers lying together: the residual. Not covered by this design.
- A dishonest gateway ignores all these checks. The checks protect against a dishonest customer, not against the
  gateway the zone points to.
- A stale declaration: a route ends when its declaration ends, under ADR-069 §2 and field 9.

### Tests

- Two agreeing answers pass; one answer alone does not; disagreeing answers give no agreed answer.
- A string for another account is not a conflict; each declaration counts only its own string.
- Several strings in one set: one match is enough.
- Account change without a cut; buyer beside seller; a restart during the one-hour grace.
- No agreed answer for 24 hours closes the route; a restart does not start a new period.
- A quota used up holds the checks and keeps the last agreed state.
- A name not in canonical form is refused.
- A resolver that fails the start check is not used.
- A CNAME at the full name or the record name is refused.
- The TLS-ALPN `acme-tls/1` protocol and plain-text port 80 for a declared name are refused. The ALPN parser has
  a fuzz seed.

### Precisions (with slice 1)

- A string is the value of one TXT record, with its pieces joined and nothing between them.
- The u16 length is big endian, as in ADR-069. The test vector for `h` is in
  `control-plane/internal/ownname/testdata/vectors.json`; the customer's tool must reproduce it.
- A CNAME at the record name counts as absent for a name already routed, so the one-hour grace starts. A CNAME at
  the full name refuses a new declaration.
- After a restart, the check runs first. Without an agreed answer, a route that was open on disk opens again for
  what is left of its 24 hours or of its one hour; a name that was not open stays closed.

### Slices

1. (no network) the check function, the agreement rule, and the routes table, with fake resolvers and the tests
   above.
2. (loopback) three DNS stubs on 127.0.0.1 behind the same channel interface. A route is refused with one stub
   answering and accepted with two agreeing. Removal closes it after a short test grace.
3. Real resolvers over an authenticated channel, with the start check, one live test on a zone the team
   controls.
4. The customer guide's checklist, run once.
5. Rate limits with a load test, after these.
