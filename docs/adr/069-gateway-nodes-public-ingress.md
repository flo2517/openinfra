# ADR-069: Gateway nodes for public workload ingress (#54)

## Status

Accepted, 2026-12-22, by the repository owner (Florian), who approved gateway nodes for load balancing and opened no port on his own box. The bond (open question 1), the revocation bound (2) and the metadata choice (3) follow the recommendations in the open questions below and are to be confirmed before the gateway pallet and any public listener. Refs #54 (gateway nodes), #348 (ADR-056, replica routing), #352 (ADR-066, on-demand invocation). Written at the coordinator's request, after the Phase 1 gate in ADR-038 Amendment 1 (Proposed). This document lifts no `AGENTS.md` prohibition and changes no code.

**Numbering note.** `065` is ADR-065 (P2P mesh, PR #447), `066` is ADR-066 (on-demand invocation, PR #448), `067` is ADR-067 (caller-to-Agent authentication, proposed in #448's branch), and `068` is reserved for decentralized storage (#453). This file takes `069`.

**Gate.** Issue #54 cites "ADR-017", which does not exist in `docs/adr/`. The gate that ADR-012 §6 actually names for Stage 2 is the P2P mesh (ADR-020, not accepted; ADR-065 is its proposal). Acceptance of this ADR is therefore not enough: gateways reach private workloads over the mesh, so ADR-065 must be accepted first. _Update 2026-12-21: ADR-065 (P2P mesh) has been accepted by the repository owner; its first runtime slice is in progress. The gate for G1 is therefore met once this ADR is accepted._ Transport and the caller check are taken from ADR-067 and are not redefined here.

## Context

A workload today has no public address. Its provider does not expose a port to the internet by design (ADR-006, ADR-012). ADR-012 §1 names a **gateway node** as a separate role: it terminates public ingress and routes into the private mesh. ADR-012 §2 trusts a gateway for reachability only. Its threat row (ADR-012 §2, gateway) is: traffic interception, selective blackholing, metadata harvesting. ADR-043 §1 forbids a Portal from being on a required packet path, so a gateway is not a Portal.

Replica routing (ADR-056 §2–§3) needs exactly this role: a public address for a replica group, with traffic spread over live replicas by a pure function of finalized state and signed observations.

## Decision

### 1. Roles and trust

- A gateway is a provider-like operator that runs the gateway process. It is **not** a Control Plane and holds no authority over leases (ADR-043).
- A gateway can drop or delay traffic. It cannot read or alter tenant traffic undetected (#54 acceptance criteria).
- Gateways are a **separate registry**, not providers. Each gateway is bonded, with a public endpoint and a transport key, in a new on-chain registry (`pallet-gateway-registry`, a new pallet following the ADR-029/036 precedent). Recommendation: a bond, so gateway misbehaviour is slashable by the same machinery as providers (#54 acceptance: accountability). The pallet's shape is an open question below, not decided here.

### 2. Traffic is passed through, not terminated

- The gateway **cannot read or alter tenant content only if the client uses TLS end to end** with the tenant's workload. Without that, the pass-through still carries plaintext past the gateway, and this ADR gives no protection for it.
- The gateway **does not terminate TLS**. It reads only the SNI (or the route key) and forwards the TCP stream to the Agent-hosted endpoint. The tenant's certificate and keys stay with the tenant's workload.
- This is the only way to meet the #54 rule that a malicious gateway cannot read or alter traffic. A terminating gateway would hold plaintext.
- A **browser-facing** certificate is RSA (ADR-048: RSA only for browser-facing HTTPS). Ed25519 and NIST curves are not used on this path.
- Gateway-to-Agent transport uses ADR-067 §1: the Agent's key is read from finalized chain state and pinned. The gateway never trusts a CA.

### 3. Routing is authorized by a finalized lease

- A route exists only if (a) the lease is `Active` on finalized chain state, and (b) the tenant has declared public ingress for that workload in a signed spec revision (the opt-in that ADR-012 §2's gateway row names).
- The route table is derived (ADR-056 §3): each gateway rebuilds it from finalized state and signed observations. Two gateways given the same inputs produce the same table, and any party can recompute it.
- **Revocation bound:** a lease that leaves `Active`, or a revoked caller key (ADR-067 §4), removes the route at the next finalized read. The bound is stated as an open question (the recommended value: at most 2 finalized blocks plus one table refresh).

### 4. Abuse and amplification

*Slice 1 note (2026-12-21).* The loopback slice bounds connections in total and per source address (defaults 256 and 16), and closes a connection after one minute with no bytes in either direction. These bounds need no product choice. The rate limits in open question 5 remain open.

*Slice 1 note (2026-12-21).* New connections are spread round-robin over the routable replicas, in ascending lease order. A connection stays on the replica it was given until it ends. Load-aware spreading is not part of this slice.

- Each gateway rate-limits per source address and per route. Limits are local policy, but a route's declared maximum is in the signed spec and the gateway enforces it.
- A gateway never forwards to an address that is not a route's Agent endpoint, so it cannot be used to reach a third party (#54 amplification criterion).
- The gateway does not authenticate public clients. Public traffic is public. Authentication of tenant-only paths is ADR-067's job, not this ADR's.

### 5. Blackholing and detection

- Selective blackholing is detected by recomputation: any party compares the gateway's served table with the table derived from finalized state (ADR-056 §3 pattern). A mismatch is an observation signed by the observer, and it feeds the gateway's reputation like a provider's.
- Availability of each gateway is measured by signed probes and attributed to the gateway's key, so reputation and penalties apply (#54 accountability criterion).

### 6. Degraded state is explicit

- A route with zero live replicas, or no gateway for a workload, is an **explicit error** returned to the public client (503 with an error code). It is never a silent empty success and never reported as healthy (AGENTS.md: no success before confirmation).

*Slice 1 note (2026-12-21).* This applies to an HTTP route only. A pass-through TCP route cannot send an error answer without reading the protocol, which §2 forbids. Such a route closes the connection and records the reason in the gateway's own log and counters. An explicit error answer is required only when an HTTP mode exists.

### 7. Phases

| Phase | Scope | Gate |
|---|---|---|
| G1 | Gateway registry on chain, static route per workload (one replica, tenant-declared) | ADR-069 accepted and ADR-065 accepted |
| G2 | Replica group routing (ADR-056 Phase 2) | G1, plus ADR-038 Amendment 1 accepted |
| G3 | Gateway selection and failover between gateways | G2 and a measured availability record |

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Gateway reads tenant plaintext | Pass-through, no termination (§2) |
| Gateway alters traffic undetected | The stream is end-to-end TLS to the tenant's certificate; alteration fails the handshake |
| Selective blackholing | Recomputed tables and signed probes (§5) |
| Metadata harvesting (SNI, timing) | Unchanged and disclosed: a gateway sees the route key. Not solved here (open question) |
| Gateway as amplifier | Forwards only to route endpoints (§4) |
| Revoked lease still routed | Finalized read removes the route (§3) |

## Tests required (for the implementing PRs)

1. Ingress to a healthy workload succeeds end to end, with the gateway never holding plaintext (captured traffic is ciphertext).
2. Gateway failure: the public client fails over to a second gateway (G3).
3. A lease leaving `Active` removes the route within the stated bound.
4. A gateway forwarding to an address outside the route is refused.
5. Abusive public traffic is rate-limited without affecting other routes.
6. A route with zero live replicas returns the explicit error, never 200.

## Out of scope

- The P2P mesh itself (ADR-065, ADR-020).
- Name resolution and DNS (#55).
- Caller authentication for tenant-only paths (ADR-067).
- Replica placement and anti-affinity (ADR-038 Amendment 1).
- Pricing and bandwidth fees (ADR-046, ADR-059).

## Open questions for the accepting reviewer

1. **Gateway registry shape** (bond amount decided 2026-12-22, see the decision note after Amendment 1): a new pallet with a bond (recommended), or a field on the provider registry? Recommendation: new pallet, to keep the provider and gateway roles separate.
2. **Revocation bound**: confirm "2 finalized blocks plus one table refresh", or give a number.
3. **Metadata**: accept that a gateway sees the SNI or route key, or require ECH (not yet standard for every client)?
4. **Gate order**: *Settled by the coordinator, 2026-12-21:* ADR-065 is accepted, so G1 needs only this ADR accepted.
5. **Public-facing rate limits**: values are product choices.

## Amendment 1 (Accepted): proof of endpoint ownership at the address (GW1b)

*Accepted 2026-12-22, decided by the coordinator under Florian's delegation of technical acceptances (his answer "Oui" of 2026-12-21, 22:14 UTC). It is a technical choice that only tightens the design. It replaces an earlier draft that the security read found unsound.*

**Problem.** A replica's endpoint is whatever address is registered for it. Nothing in the registry proves that the address is the Agent's, so the gateway would relay a caller's connection to a host the Agent does not run, from the gateway's own address. Section 4's claim that the gateway "cannot be used to reach a third party" needs proof that the endpoint belongs to the provider who owns the replica.

**What it protects against.** A gateway or provider pointing public traffic at a third party's host, at a service that is not the tenant's workload, or at an old endpoint the provider no longer controls.

**Mechanism.** The proof is made at the address itself, not in a registration record.

1. Before a route is built, and again at each refresh, the gateway connects to the endpoint and sends a fresh challenge: 32 random bytes chosen by the gateway, the lease id, and the finalized block hash the gateway read the route at.
2. The provider's Agent answers with a composite signature (ADR-050: Ed25519 and ML-DSA-65) over a domain-separated message that contains the challenge, the chain's genesis hash, the provider's account, the lease id, the exact endpoint string, and the block number the key was read at.
3. The gateway verifies the answer against the provider key that is finalized at that block. Only then does it send traffic to the address.

**Who chooses what.**
- The block, and so the key, is chosen by the gateway at a finalized block it reads. A block named by the responder is never used.
- The Agent signs only its own configured address and its own leases. The gateway compares the signed address with the address it actually called, and refuses on any difference.
- Who may challenge (GP3b): an Agent answers only a challenge signed by a registered gateway. The signing key is the gateway's transport key, read from its registry entry at finalized state, and the signature covers a domain tag, the gateway's account and the whole challenge. A challenge is also refused when its nonce was seen in the window (replay). Each registered gateway has its own budget per window, so one gateway cannot use up another's. Unsigned challenges are refused and share no budget, so an arbitrary party cannot make an Agent sign and cannot take replicas out of routing by using up a shared cap.

GP3c (added with #629): the Agent first checks that a challenge targets it (genesis, account, address and lease), before anything is charged. A challenge for another Agent, replayed here, costs nothing. The Agent then refuses a challenge whose finalized block is more than 20 blocks ahead of its own head (GP3d: the Agent's own lag margin, MaxFinalityLag) or more than 100 blocks old (proposed), and keeps each nonce for as long as its challenge can still be fresh. The total cap counts only challenges already admitted, so a refused challenge spends no shared budget. The per-source limit of Amendment 1 (GP3) still applies to the Agent's answers to anyone else's probe, and the total cap stays as a second bound.

GP3e (replay across a head that reads lower, and across a restart): the Agent keeps the highest finalized head it has seen, so a head that reads lower again cannot drop a kept nonce. Nonces are kept in memory only, so after a restart the Agent refuses every challenge whose finalized block is at or below its startup head plus the lag margin (20 blocks). A challenge admitted just before a restart therefore cannot be replayed after it. The startup head is required by the gate's constructor, so no gate runs without one.
- The probe follows the GW1 address policy (literal, public, not the gateway's own address) and backs off after a failure, so a failing endpoint cannot be used to hammer a host.
- An answer is valid only on the connection that carried its challenge. There is no cache of answers.

**Why each part is there.**
- *Fresh challenge:* an old answer cannot be replayed to a new gateway or a new route.
- *Genesis hash:* the same key on another chain cannot answer.
- *Account and lease id:* a signed answer for one lease cannot be used for another lease or provider.
- *Exact endpoint string:* a provider cannot sign for an address it does not serve, and the answer names the address actually connected to.
- *Finalized key at the named block:* key rotation takes effect at a finalized block; an answer under a rotated-out key is refused.
- *Refresh at each route rebuild:* a lost endpoint or a rotated key stops routing within the revocation bound (open question 2).

**Remaining limits, stated plainly.**
- An address can change between two refreshes. A host that loses its address keeps its route until the next refresh, within the revocation bound.
- A proven host can forward elsewhere. The proof shows that the address is the provider's, not that the provider's service behind it is honest. Tenant TLS end to end (section 2) is what protects the content.

**Not in this amendment.**
- Whether the bond or slashing also applies to an endpoint that fails the proof (a security and money choice; open questions 1 and 3).
- The revocation bound (open question 2).
- Whether the gateway verifies the proof before or after the TLS handshake of the tenant's traffic. Both are possible; the choice changes what a gateway learns when it probes an address.

**Gate.** Needed before any public listener, and before routes come from chain state for a caller other than tests (GW2 to GW4 and GW1b). For the public listener slice, also limit IPv6 to global unicast, and add a second cap per wider IPv6 prefix than /64.

**Decided 2026-12-22 by the owner (open question 1, bond).** The gateway bond starts at 100, in the same unit as the validator dispute bond. Governance can change it. Reasoning: a gateway can disrupt traffic but holds no data, so it is priced below a provider's stake of 1,000. The amount is the owner's decision.

## Amendment 2: what the gateway reads, and the tenant's ingress declaration (Proposed, 2026-12-22)

Refs #54. Proposed; security reads this text together with the code before the coordinator decides.

### 1. What the gateway reads from finalized state

Read-only, at one finalized block, for each lease of a group:

- **(a) Lease status.** `pallet-lease` `Leases`: whether the lease is `Active`. The Agent already reads this under ADR-044 §2, so the gateway is a second reader of the same storage. Nothing new is stored.
- **(b) Provider key and account.** `pallet-provider-registry`: the provider's composite public key and account. They are used for the endpoint proof (Amendment 1). The key comes from finalized state, never from the responder (GP4).
- **(c) The tenant's ingress declaration.** Described in §2. It is not on chain.

The gateway writes nothing to the chain.

### 2. The ingress declaration

The declaration is a small record the tenant signs and sends to the gateways it chooses. It is not the spec. The full spec, with the image, settings and sealed data, is never sent to a gateway (ADR-045).

Fields, in this order, fixed width or length-prefixed:

1. the route label: 1 to 63 bytes, lowercase letters, digits and hyphens. It is for display only;
2. the route suffix: 16 bytes, the first 128 bits of the BLAKE2b-256 of the tenant's composite public key (the same anchor as ADR-068 Amendment 1 §2's `grant_key_id`);
3. the lease id, u64 big endian;
4. the workload port, u16 big endian;
5. the chain's genesis hash, 32 bytes;
6. the tenant's account, 32 bytes: the Ed25519 half of the composite key;
7. the allowed gateway accounts: a count (u16), then each 32-byte account, sorted and without duplicates, at most 64;
8. the revision, u64 big endian, strictly increasing per lease;
9. the expiry, a finalized block number, u64 big endian.

The signature is the composite signature (ADR-050 §1) over those bytes, under the context `openinfra/gateway-ingress/v1`. The composite public key travels with the declaration.

### 3. What a gateway checks, in order

1. The composite public key's Ed25519 half equals the tenant account on the finalized lease. The lease's tenant is read from finalized state. This is the same binding ADR-068 Amendment 1 uses for the read grant.
2. The route suffix equals the first 16 bytes of the BLAKE2b-256 of the composite public key.
3. The composite signature verifies over the declaration bytes.
4. The lease is `Active` at the finalized block read.
5. The gateway's own account is in the allowed list.
6. The revision is higher than the last revision this gateway accepted for the lease. The last revision is stored on the gateway's disk, written atomically before the route opens, so a restart is not a replay window.
7. The expiry is later than the finalized block.

A failed check opens no route. A route ends at the declaration's expiry, when the lease leaves `Active`, or when a newer revision removes it. The revocation bound of §3 of this ADR still applies.

### 4. Limit of the first link

Until the ML-DSA half of tenant keys is on chain, the link from the tenant account to the declaration rests on the Ed25519 half alone, as in ADR-050 stage 1. The ML-DSA half is bound by the route suffix, which is a hash over both halves. A forged ML-DSA half would change the suffix, so it cannot be substituted without changing the name.

### 5. Names

A first-come name is refused. A tenant could sign first and take a name that someone else chose. The suffix is derived from the tenant's own key, so two tenants cannot produce the same suffix, and only the key holder can sign for it. The label is display only, and nothing about it is unique.

Human-readable domain names need proof of control of the domain, which belongs to the decentralized DNS work (#55) and is out of scope here.

### 6. What the gateway learns

The route label and suffix, the port, the lease, the tenant account, the allowed gateway accounts, the endpoints, and the expiry. Not the content. The label is visible to the gateway only. Nothing here is published on chain.

