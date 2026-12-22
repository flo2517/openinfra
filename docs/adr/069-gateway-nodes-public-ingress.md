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
- Key for the proof (GR2): the proof is verified with the provider's key at finalized state. The registry holds one 32-byte Ed25519 key, so the ML-DSA half of the proof has no on-chain anchor. Until one exists the gateway checks the Ed25519 half against the registry, as Amendment 2 §4 says.
- Who may challenge (GP3b): an Agent answers only a challenge signed by a registered gateway. The signing key is the gateway's transport key, read from its registry entry at finalized state, and the signature covers a domain tag, the gateway's account and the whole challenge. A challenge is also refused when its nonce was seen in the window (replay). Each registered gateway has its own budget per window, so one gateway cannot use up another's. Unsigned challenges are refused and share no budget, so an arbitrary party cannot make an Agent sign and cannot take replicas out of routing by using up a shared cap.

GP3c (added with #629): the Agent first checks that a challenge targets it (genesis, account, address and lease), before anything is charged. A challenge for another Agent, replayed here, costs nothing. The Agent then refuses a challenge whose finalized block is more than 20 blocks ahead of its own head (GP3d: the Agent's own lag margin, MaxFinalityLag) or more than 100 blocks old (proposed), and keeps each nonce for as long as its challenge can still be fresh. The total cap counts only challenges already admitted, so a refused challenge spends no shared budget. The per-source limit of Amendment 1 (GP3) still applies to the Agent's answers to anyone else's probe, and the total cap stays as a second bound.

GP3e (replay across a head that reads lower, and across a restart): the Agent keeps the highest finalized head it has seen, so a head that reads lower again cannot drop a kept nonce. Nonces are kept in memory only, so after a restart the Agent refuses every challenge whose finalized block is at or below its startup head plus the lag margin (20 blocks). A challenge admitted just before a restart therefore cannot be replayed after it. The startup head is required by the gate's constructor, so no gate runs without one.
- The probe follows the GW1 address policy (literal, public, not the gateway's own address) and backs off after a failure, so a failing endpoint cannot be used to hammer a host.
- GE4: a failing host backs off on every one of its ports, and each provider account has a budget of failed probes per window (20 per 10 minutes, local policy). State is keyed by the parsed address, so every spelling of one address shares one back-off and one budget (GE4b). An exhausted budget stops new and failing endpoints only; a healthy endpoint of the same account keeps being probed (GE4c). Restart retries of a recently healthy endpoint keep their own 5 s schedule and do not spend the budget, so a restart is not slowed by the host back-off.
- GE5: the forbidden set for an endpoint is the gateway's interface addresses (read on each use, exact hosts, non-loopback) plus the operator's list. The list takes single addresses and ranges, IPv4 and IPv6, and IPv4-mapped IPv6 addresses compare as the IPv4 address they map. The list must be set explicitly: either entries, or `NoOwnAddresses` for an operator with nothing to add. Neither, or both, is an error at start-up. The address dialled is checked as well as the one validated. If the interface addresses cannot be read, or none is non-loopback, the gateway refuses to route at all.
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

## Amendment 2: what the gateway reads, and the tenant's ingress declaration (Accepted 2026-12-22 by Florian, GR7 Option A)

Refs #54. Proposed. Security reads this text together with the code before the coordinator decides.

### 1. What the gateway reads from finalized state

Read-only, at one finalized block, for each lease of a group:

- **(a) Lease status and consumer.** `pallet-lease` `Leases`: whether the lease is `Active`, and its consumer account. The Agent already reads this under ADR-044 §2. The consumer is the tenant's account. On a custodial lease the consumer is the Control Plane's account, so one account and key sign for every tenant it serves, and their routes share a key (see §5, custodial note).
- **(b) Provider endpoint key and account.** `pallet-provider-registry`: the provider's account and its 32-byte key. The key is used for the endpoint proof (Amendment 1). It comes from finalized state, never from the responder (GP4). The registry holds one 32-byte key, so the ML-DSA half of the proof has no on-chain anchor yet (see §4).
- **(c) The published port for the lease.** The host and port the Agent published for the lease are read from finalized state, not from the tenant (GR1, §3).
- **(d) The tenant's ingress declaration.** §2. It is not on chain.

The gateway writes nothing to the chain.

### 2. The ingress declaration

The declaration is a small record the tenant signs and sends to the gateways it chooses. It is not the spec. The full spec, with the image, settings and sealed data, is never sent to a gateway (ADR-045).

Fields, in this order, fixed width or length-prefixed:

1. the route label: 1 to 63 bytes, lowercase letters, digits and hyphens, with the label rules of §5;
2. the route suffix: 16 bytes, the first 128 bits of the BLAKE2b-256 of the tag `openinfra/gateway-ingress-suffix/v1`, the tenant's composite public key and the label (§5);
3. the lease id, u64 big endian;
4. the workload port, u16 big endian (it must equal the published port of (c), see §3);
5. the chain's genesis hash, 32 bytes;
6. the tenant's account, 32 bytes: the Ed25519 half of the composite key;
7. the gateway account: one 32-byte account, the one gateway this declaration names (GR6b). The tenant signs one declaration per gateway, so a gateway never sees the other gateways of the tenant (§5);
8. the revision, u64 big endian, strictly increasing per lease;
9. the expiry, a finalized block number, u64 big endian, at most one day of blocks ahead (28800 blocks at 3 s). The tenant's tool renews the declaration automatically before it ends (§6).

The signature is the composite signature (ADR-050 §1) over those bytes, under the context `openinfra/gateway-ingress/v1`. The composite public key travels with the declaration.

### 3. What a gateway checks, and what the proof covers

Checks, in order:

1. The composite key's Ed25519 half equals the consumer account of the lease at finalized state (a). The comparison is made in the caller that reads the lease, not in the declaration code alone, so a declaration cannot be checked against a lease it does not name.
2. The route suffix equals the BLAKE2b-256 derivation of §2, field 2.
3. The composite signature verifies over the declaration bytes.
4. The lease is `Active` at the finalized block read.
5. The declaration names this gateway's own account (field 7). A declaration for another gateway is not this gateway's, and it is not recorded here.
6. Revision: higher than the last recorded for the pair (lease, this gateway), or equal with the same digest (a restart replays the current declaration, GR6c). The revision counter is kept per lease and per gateway (GR6b), so one gateway's stream cannot block or close another's. A gateway records every authentic declaration that names it at checks 1 to 3, before the lease and expiry checks (GR6). A newer declaration that has expired closes the route it had open, and is recorded so an older one cannot reopen it.
7. The expiry is later than the finalized block and no more than one day ahead.

**GR8 (chain).** Before anything is read or recorded, the declaration's genesis hash (field 5) must equal the gateway's own chain genesis. A declaration signed for another chain opens nothing and records nothing.

A failed check opens no route. A newer revision that was recorded (check 6) closes the route it had open, even when a later check refuses the new declaration. A route ends at the declaration's expiry, or when the lease leaves `Active`.

**Refresh timing (GR3).** A gateway probes all the leases of a group together, under one budget of 4 s. The route deadline is the ttl of 16 s for a 10 s refresh. The 6 s between them must hold a slow probe, so two slow replicas cannot drop healthy leases. A lease that misses its probe loses its route at its deadline and not earlier.

**After an Agent restart (gateway side only).** A replica that answered in the last five minutes is retried every 5 s, with jitter, for two minutes after its first failure. Only after that does the growing back-off start. A replica that never answered keeps the growing back-off from its first failure. The Agent is unchanged, and no new message is added to the protocol. The cost: after an Agent restart the replica is out of routing for about one minute, the time the Agent takes to come back and to pass the startup refusal of §3 (20 blocks, about 60 s at 3 s). A site with several replicas loses nothing it cannot spare, since the others carry the traffic. A site with a single replica is unreachable through the gateway for that minute.

**GR1: the port belongs to the lease.** The Agent answers a challenge for (lease, host:port) only when host:port is the one it published for that lease. The proof of Amendment 1 then covers the port as well as the address. The gateway routes to exactly the proven host and port, and the workload port in the declaration must equal the published port of (c). A tenant therefore cannot put its name on another tenant's port or on the Agent's own services. *Status: built. The Agent's answer (Rust and Go) takes the published host and port per lease and refuses any other. The caller (§3) takes the port from the finalized lease.* **GR1b (who writes it):** the host and port published for a lease are written by the provider's account, per lease, and only for a lease the provider serves. No pallet stores a per-lease endpoint yet, so the gateway's reader cannot read it yet; the storage is a decision for the reader's slice, and this text claims no storage.

### 4. The limit of the first link

**GR2: the provider's proof.** The registry holds one 32-byte key per provider. The proof of Amendment 1 is composite (Ed25519 and ML-DSA-65), but the ML-DSA half of a provider's key is not on chain, so no finalized state can anchor it. Until it is, a gateway checks the Ed25519 half against the registry, and the ML-DSA half is not checked against any chain record. Three conditions make that acceptable for now: (i) no text in this ADR or elsewhere says the link is post-quantum protected; (ii) the reader compares the first 32 bytes of the Agent's composite key with the registry key; (iii) the full composite signature is still verified. The cheap anchor (not built) is the Agent's on-chain host and port record for a lease: it can carry the fingerprint (BLAKE2b-256) of the Agent's composite key at no extra write, and the gateway then compares the composite key against that fingerprint. The answer stays bound to the address, the lease, the genesis, the account and the port, so the Ed25519 half alone cannot make a proof for another place. Where the ML-DSA key comes from is a decision for the provider-key work (ADR-050 stage 2 onward). Until then, the text of Amendment 1 must not say the composite key comes from the registry.

*GE6:* the fingerprint of Amendment 3 gives no post-quantum protection by itself. The record is authorised by the provider's classical Ed25519 signature on the extrinsic, so a quantum attacker who forges that signature can write a record, and the fingerprint then names a key of the attacker's choosing. The composite signature on the challenge is what the fingerprint is compared against, so it protects a route only as far as the record is trusted.

**The same for tenants.** The consumer's account is its Ed25519 key. Its ML-DSA half is bound only through the route suffix (§5).

Until the ML-DSA half of tenant keys, and of provider keys, is on chain, the link from the account to the declaration rests on the Ed25519 half alone, as in ADR-050 stage 1. The route suffix covers both halves of the tenant's key, so an ML-DSA half cannot be swapped without changing the name. The same is true of the provider's proof: its ML-DSA half has no on-chain anchor, so the proof checks the Ed25519 half against the registry only.

Revisions are per lease, not per key. Whoever holds only the Ed25519 half can therefore replace the route with a higher revision under the same suffix, which removes the real name for its duration. That is the same exposure as the account itself until ML-DSA keys are on chain.

### 5. Names, labels and the public side

- **Derivation.** The suffix is the BLAKE2b-256 of a tag, the tenant's composite key and the label. It is 128 bits, so a second key that produces a victim's suffix costs about 2^128. A first-come name is refused, because a tenant could sign first and take a name someone else chose. Only the key holder can produce a suffix.
- **Unlinkable sites.** Two sites of one tenant have different labels, so they have different suffixes. A passive observer cannot link them from the name. The gateway sees both names only if it carries both.
- **Label rules (GR5).** Lowercase letters, digits and hyphens. No leading or trailing hyphen, and no hyphen in positions 3 and 4 (so no `xn--` form). At most 63 bytes, and the whole host name, label plus suffix, must fit in one DNS label.
- **The label is public.** The label is part of the host name, sent in clear in every TLS client hello, so it is public. It is not "visible to the gateway only". The label is free text within the rules, so a tenant may choose `bank-login`. That residual is the tenant's choice and is not checked.
- **The gateway list (GR4 note).** A gateway is not shown the other gateways of the tenant. Each gateway receives its own declaration, so it learns only its own account, not the list.
- **Custodial leases.** On a custodial lease the signer is the Control Plane's account. All its tenants share that key, and their routes share its signing authority. This must be said to the tenant at sign-up.

### 6. Replay, recording and expiry (GR6)

- **Recording.** A gateway records the revision and the digest of every authentic declaration that names it, for each (lease, gateway) pair, before the lease and expiry checks. Withdrawal is a newer revision with an expiry that has passed. An older declaration then cannot reopen the route. The record holds the digest, so a restart accepts the current declaration again (GR6c), and an equal revision with another digest is refused.
- **Store (GR6d, GR6).** The record is an append-only log, compacted now and then, not rewritten on each accept. A second process cannot open it: the file is locked for the life of the gateway. Each (lease, gateway) pair has a write allowance: a burst of three writes at once (so a normal withdrawal is written at once), then one write per interval (10 s, local policy). A tenant cannot make the gateway fsync per request. A newer revision is in memory at once, so a withdrawal closes its route immediately. A write over the allowance waits for a timer that the store arms itself, which writes the newest revision of the pair when its next write is allowed; the store also writes everything pending on close. **Crash window:** a revision still in memory when the gateway crashes is lost, so the previous declaration is accepted again after a restart, until its own expiry. The window is at most one write interval per pair, and it is bounded by the one-day expiry. A torn final line from a crash is truncated on load, because it was never acknowledged; a damaged line anywhere else stops the gateway. A lease's entries are dropped when the lease ends (Forget). The store holds 139 bytes per (lease, gateway) entry (measured), so its size is not the limit.
- **Expiry.** At most one day ahead of the finalized block (§2 field 9). A gateway that lost its disk has no record, so an old declaration can replay to it until its expiry. One day bounds that window. The tenant's tool renews the declaration automatically before it ends, so a healthy route does not lapse.
- **Anchoring (option, not chosen).** Anchor the current revision on chain as a 32-byte commitment in the tenant's own record. A gateway would then accept only the revision the chain holds, which closes replay entirely. The cost is one small write per revision, which is a fee on the tenant and a finalized read for each gateway per refresh. A 32-byte commitment reveals nothing about the route.
- **Storage.** The store keeps one entry per lease and drops it when the lease ends. It is written before a route opens, and the directory is synced after each rename.

### 7. What a gateway learns, and what it can do with it (GR7)

A gateway learns: the label and suffix (the public name), the port, the lease, the tenant account and composite key, the expiry, and the endpoints it routes to. From traffic it learns client addresses, times and volumes, and the name.

**Content.** An honest gateway passes TLS through and sees no content, provided TLS ends in the workload (§2 of ADR-069). A dishonest gateway can do more. If the public name lies in a DNS zone the gateway operator controls, that operator can obtain a browser-trusted certificate for the name and end TLS itself. Nothing in the protocol prevents this. Certificate transparency shows it only after the fact. So "the gateway sees the name, not the content" is true against a curious gateway and not against a dishonest one. There are two ways to close the gap:

- **Option A: the tenant's own domain (#55).** The name sits in a domain the tenant controls, so the gateway cannot obtain the certificate without the tenant's cooperation. This needs decentralized DNS and does not exist yet.
- **Option B: the client checks the tenant's key.** The workload proves its TLS key with the tenant's composite key, and the client checks that the key hashes to the name's suffix. This works for SDK and CLI clients. A browser cannot do it, so browser traffic keeps the gap.

**Decided 2026-12-22 by Florian: Option A, as the coordinator recommended.** Sensitive sites use a name in the tenant's own domain. Names the platform provides are kept for trials, and every place that lets a user pick a provided name (the tenant tool and the docs) shows a clear warning that a dishonest gateway can read the content of such a site. Option B will be an extra check for the platform's own SDK and CLI clients, where it is cheap. Nothing does that check yet. It is not a substitute for Option A, and browsers keep the honest-gateway guarantee until Option A exists. The tool and docs changes are not in this PR: they follow once the declaration and the routes are on main.

**What Option A protects, and the exact step (GR7b).** A dishonest gateway does not need to control the zone. The name points to the gateway's address, so the gateway receives the certificate authority's HTTP or TLS validation itself, and can end TLS with a certificate it obtains. Your own domain therefore does not close the gap by itself: a CAA record must stop issuance to anyone but the tenant. The record must limit issuance to the tenant's own ACME account (`accounturi`) and to DNS validation (`validationmethods=dns-01`), which the gateway cannot answer for a name it does not control. Both parameters are defined by RFC 8657. The steps:

1. Create an ACME account with your certificate authority, and note its account URI.
2. Point the name at your own host with address records (A and AAAA). Do not make it a CNAME to a name the gateway's operator controls: the authority follows the alias and checks the CAA record of the target, not yours. A CNAME is allowed only to a target in a zone you control, or in a zone the operator does not run.
3. Publish these records at the zone apex, with your own account URI in place of the example one:

```
example.com.  IN CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=dns-01"
example.com.  IN CAA 0 issuewild ";"
```

4. Check with `dig +short CAA example.com`, and confirm that your certificate authority enforces the RFC 8657 parameters before you rely on it.

Without the record, Option A is not in force, and the sensitive site keeps the honest-gateway guarantee only.

*Status of this text:* written without access to RFC 8659 (section 3, the CNAME rule) or to the certificate authority's CAA page. The sandbox could not reach either. The CNAME rule, the parameter names and the example must be checked against both sources before this text is relied on. Links to be added: RFC 8659 and the authority's CAA page.

