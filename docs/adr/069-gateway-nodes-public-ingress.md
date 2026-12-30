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
- **Revocation bound:** a lease that leaves `Active`, or a revoked caller key (ADR-067 §4), removes the route at the next refresh that reads the finalized view. The refresh runs every 10 s, so the bound is the block that shows the change plus one refresh. While the chain view is stalled or late, a revoked route can stay open 60 to 90 s longer, until the view rules close all routes (see "What opens and what closes").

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

A failed check opens no route. A newer revision that was recorded (check 6) closes the route it had open, even when a later check refuses the new declaration. A route ends at the declaration's expiry, or when the lease leaves `Active`. After a recorded refusal the old route stays closed: the tenant must sign a new revision to open it again, because the refused revision cannot be replayed to reopen it (GJ6).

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

**Decided 2026-12-22 by Florian: Option A, as the coordinator recommended.** Sensitive sites use a name in the tenant's own domain. Names the platform provides are kept for trials, and every place that lets a user pick a provided name (the tenant tool and the docs) shows a clear warning that a dishonest gateway can read the content of such a site. Option B will be an extra check for the platform's own SDK and CLI clients, where it is cheap. Nothing does that check yet. It is not a substitute for Option A, and browsers keep the honest-gateway guarantee until Option A exists. For v4.0, customers use a name in their own domain only (Florian, 2026-12-24). Names the network provides come in a later version (ADR-082). The tool and docs changes are not in this PR: they follow once the declaration and the routes are on main.

**What Option A protects, and the exact step (GR7b).** A dishonest gateway does not need to control the zone. The name points to the gateway's address, so the gateway receives the certificate authority's HTTP or TLS validation itself, and can end TLS with a certificate it obtains. Your own domain therefore does not close the gap by itself: a CAA record must stop issuance to anyone but the tenant. The record must limit issuance to the tenant's own ACME account (`accounturi`) and to DNS validation (`validationmethods=dns-01`), which the gateway cannot answer for a name it does not control. Both parameters are defined by RFC 8657. The steps:

1. Create an ACME account with your certificate authority, and note its account URI.
2. Point the name at the gateway's addresses with A and AAAA records, not with a CNAME to a name its operator controls. A gateway change then means updating those records. A CNAME is not used here: if its target carries its own CAA record, that record replaces yours, and the operator of the target can add one at any time.
3. Publish these records at the zone apex, with your own account URI in place of the example one:

```
example.com.  IN CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=dns-01"
example.com.  IN CAA 0 issuewild ";"
```

4. Check with `dig +short CAA example.com`, and confirm that your certificate authority enforces the RFC 8657 parameters before you rely on it.

Without the record, Option A is not in force, and the sensitive site keeps the honest-gateway guarantee only.

References: RFC 8657 (`accounturi`, `validationmethods`), RFC 8659 (CAA, including the CNAME rule in section 3), and https://letsencrypt.org/docs/caa/.

### 8. Own-domain declarations (ADR-082 Amendment 1)

A declaration for an own-domain name uses a new version. It carries the full name and a salt in place of the
label and the suffix. Check 2 of §3 is replaced by the record check of ADR-082 Amendment 1, and the label and
suffix rules of §5 do not apply to these names. The gateway routes an own-domain name only while that record
check agrees, as the table in ADR-082 Amendment 1 says.

Fields, in this order, for version 2 of the declaration (own-domain names). Nothing is signed until this list
is accepted, and the signing context below keeps a version-2 declaration from being read as version 1:

1. signing context: the ASCII bytes `openinfra/declaration/v2` (version 1 keeps its own context)
2. full name: length (u16, big endian) and the lower-case ASCII name of ADR-082 Amendment 1
3. salt: 32 bytes, the same salt that the record hash of ADR-082 Amendment 1 covers
4. lease: u64, big endian
5. port: u16, big endian
6. genesis hash: 32 bytes
7. account: the composite public key (both halves, 1984 bytes, ADR-050)
8. gateway account: 32 bytes
9. revision: u64, big endian; the renewal keeps the same salt and full name, so the record hash does not change
10. expiry: u64 block number, big endian
11. composite signature over fields 1 to 10 (ADR-050)

The signed bytes are fields 1 to 10 concatenated in this order, with no separator and no length in front of
field 1: the 24 bytes of the signing context come first, then each field in its encoding. Every reader builds
the same bytes this way, and nothing else is signed under this context.

The composite signature of field 11 is made under the same 24 bytes as field 1, `openinfra/declaration/v2`: that
string is both the signing context passed to the composite signature (ADR-050) and the first field of the signed
bytes. A signature under any other context is refused. Verifiers check the signature with that context and the
signed bytes of fields 1 to 10.

Limit (decided by the coordinator, security read 2026-12-24): nothing on chain links the ML-DSA half of the
composite key to the account. The account's present Ed25519 key (ADR-049 Amendment 6) must be the declaration's
Ed25519 half, and the record hash vouches for the whole key. A correct declaration therefore proves that the domain's
owner published that key, not that the account's owner holds the ML-DSA half. ADR-050 stage 2 closes this.

The revision counter of field 9 is kept per pair of lease and full name, not per lease. A second name on a
lease has its own sequence, so an accepted revision for one name never closes the route of another name.

The record hash `h` of ADR-082 Amendment 1 is computed from fields 2, 3, 6 and 7, so a renewal (new revision and
expiry) keeps the same `h` and does not cut the route.

## Amendment 3: the endpoint of a lease, as a signed off-chain record (Accepted, 2026-12-23)

Status: Accepted (2026-12-23, decided by the coordinator under Florian's delegation for technical ADRs). It adds no public port, no deposit and no charge. Replaces the on-chain version of 2026-12-22, which is withdrawn. Nothing here is wired yet. Depends on the ADR-013 endpoint record (Amendment 1, PR #784) for the wire style and the address rules, and on the chain reads named below.

## Why

A gateway routes a tenant's public name to the Agent's host and port for one lease (ADR-069 §2). The address is not written on chain: many providers run from home, and an on-chain value is public and kept forever. The address moves into a signed record served by the mailboxes. The chain still decides who may be routed: the lease state and the provider's present key.

## The record

Signed bytes, in this order, with no other field and no trailing bytes:

| field | encoding |
|---|---|
| domain | `openinfra/ingress-endpoint/v1` followed by a NUL byte |
| version | u8, 1 |
| genesis | 32 bytes, the chain's genesis hash; a record for another chain is refused |
| lease_id | u64, little endian |
| provider | 32 bytes, the lease's provider account |
| port | u16 |
| key_fingerprint | 32 bytes, BLAKE2b-256 of the Agent's composite public key |
| signed_at | u64, unix seconds |
| lifetime | u32 seconds, at most 3600 |
| host_port_len | u32, at most 64 |
| host_port | ASCII, no whitespace, `literal-IP:port`, length host_port_len |

Byte order is little endian for every integer. The signed bytes are at most 217 bytes; the 256-byte limit is on the signed bytes, without the 64-byte signature (281 bytes on the wire). The Go and Rust readers each check a committed test vector, and both refuse trailing bytes and any length out of range.

The domain differs from the K6 record's domain, so neither record can pass as the other. This record has its own verify function and its own mailbox route.

The record holds no key. The provider field must be the lease's provider account, and the signature is checked with that account's present signing key, read from finalized chain state; a rotation is followed by the chain read. Nothing else in the record is trusted for the key.

The host must be a literal IP address. Names are refused. The address rules of ADR-013 Amendment 1 apply (no private, loopback, link-local, carrier-grade NAT, multicast, documentation, benchmark or Teredo ranges unless a development flag allows it). The gateway checks the address again at dial time and dials the address it checked.

## Who publishes, and when

The provider's Agent signs and publishes to each configured mailbox at start, on any change of address, on a change of its signing key (at once), and when less than a third of the lifetime remains. The Agent signs nothing while its saved signed_at is more than 60 s ahead of its clock. Before sending, the Agent saves the last signed_at on disk, and signed_at strictly rises from one record to the next, including after a restart or a clock that moved back. The same signed bytes are sent again every 300 s while the record is valid.

Publication is off unless mailbox URLs are configured. At least two mailboxes, of different operators, are configured in a public deployment.

## Who may store a record

A mailbox accepts a record only when it is signed by the present key of the lease's own provider, and the lease is Active and before its end. A record whose signed_at is more than 60 s ahead of the mailbox's clock is refused. The highest signed_at is kept with the key that signed it; when the provider's present key changes, the mailbox drops the record of the old key and starts again. The store keeps one record per lease, limits the number of leases per provider and in total, and drops a lease's record when the lease ends. A check against a list of providers is not enough.

## Who may read a record

Records are served only to registered gateways, through a signed request. A copy of a record that someone already holds stays readable and verifiable for as long as its signature is valid, so the record is a link between a lease, a key and an address that can be kept. This is stated to providers.

## Reader rules (what a gateway checks)

Key, lease state and challenge are read at one finalized block.

1. Take the newest valid record for the lease. The gateway keeps the highest signed_at per lease on disk, together with the key that signed it, and never accepts a lower one, including after a restart. The highest signed_at starts again when the provider's present key changes. A record whose signed_at is more than 60 s ahead of the gateway's clock is refused.
2. Verify the signature against the present key from chain. A record held from earlier is checked again with the present key at each refresh, not only on arrival.
3. The lease is Active and its end is in the future. An Active lease past its end is not live.
4. A record past its lifetime (signed_at plus lifetime) counts as missing.
5. The port in the record must equal the port in host_port, and the port must match the tenant's declaration of the route. The gateway checks this against the declaration it holds.
6. The composite-key challenge must answer under key_fingerprint before traffic passes. A host that is not the provider cannot answer, so no route opens for a third party.
7. Before a challenge is sent to an address that has not proved itself, the gateway's rate bounds apply: few attempts per address and few addresses per provider per hour, as set in ADR-065 Amendment 1. The gateway starts with its own ranges and the reserved ranges listed above already excluded, never with an empty list.

## What opens and what closes

Opening: a route opens only when rules 1 to 7 hold. A missing or expired record opens no new route.

Closing, and when:

- The lease is not Active, or its end has passed (chain): the route is refused at the next refresh that reads the finalized view, and open connections are closed. A stalled or lagging view is covered by the next rule.
- A newer valid record gives another address: open connections are closed at the next refresh.
- The chain view is too old: the finalized view is more than 90 s old by the gateway's clock (60 s, which is 20 blocks at 3 s, plus a 30 s allowance for clock and finality), or the finalized head has not advanced for 60 s. No new connection, and open connections are closed at that limit. The view's age is the chain's own time (Timestamp.Now at the pinned head) measured against the gateway's clock, so a gateway needs a synchronised clock. A view dated more than 30 s after the gateway's clock also closes the routes. A gateway whose clock is wrong by more than 30 s fails closed in both directions: it refuses tenants until its clock is corrected rather than route what the chain would not. The log names the rule that closed the routes and the measured age or offset. Both halves are needed: a gateway kept from the chain cannot tell how far behind it is, and without this it would keep a revoked route open.
- The provider's present key changed: no new connection until a record under the new key is held. Open connections are closed if none is held within 300 s.
- A challenge fails on a refresh: the route is refused and open connections are closed.
- The fingerprint changes for a lease: that lease's connections are closed, a new challenge is started, and the change is logged.

During a mailbox outage the held address keeps serving open connections and their challenges, and keeps opening new ones while its record is valid (at most one hour). A mailbox outage closes nothing while the held record is still valid. A record is valid for 3600 s from its signed_at; once it lapses the gateway has no proof left, so the lease's route and its open connections close. A mailbox outage longer than the time left on the last record received therefore closes the lease. The Agent renews at 2400 s of a record's age, leaving 1200 s of margin (see Amendment 3, "Who publishes, and when"). The record is only the address; the chain and the challenge decide access, so open connections keep running while the lease is Active and the challenge holds. A mailbox that hides or delays a record can stop new connections after at most an hour (the lifetime), and cannot redirect traffic.

## Strength of the fingerprint

The fingerprint is as strong as the provider's Ed25519 key, no more. Whoever holds that key can sign a different fingerprint. The on-chain form made a change a public event; this form does not. The protection is the detection above: a changed fingerprint closes the lease's connections, starts a new challenge, and is logged. The pass-through design helps as well: the tenant's TLS key is in the workload, so an impostor reached by a route sees only ciphertext.

## Replay

A captured record is valid at most `lifetime` after signed_at (at most one hour). Lease id and port are signed, so it cannot serve another lease. The highest signed_at wins, so an older address is refused. A replayed old address fails the challenge, because only the provider's composite key answers.

## Connections already open, and privacy

Open connections are kept through a mailbox outage, as above, and closed by the rules in "What opens and what closes".

Privacy: one record per lease links an address to a tenant's lease. Only registered gateways can read it, and the address is not on chain.

## Runtime

No pallet storage, no lease hook, no spec bump for the address. Needed from the runtime: the present provider key read, the lease read (Active and end), and the finalized head number. The on-chain endpoint draft is withdrawn.

## Open items for the coordinator

1. The ADR-013 Amendment 1 text (PR #784) must be accepted first; the wire style is taken from it.
2. Lifetime: 3600 s, as proposed.
3. Mailbox operators: two, of different operators, before the public slice.

## Tests

- A record signed under the K6 domain fails verification as a lease record, and the reverse.
- The committed test vector gives the same bytes and the same result in Go and Rust.
- Trailing bytes, a host_port over 64 bytes, a name in place of a literal address, and a record for another genesis are refused.
- The highest signed_at wins, also after a restart; a lower one is refused.
- A held record is refused when the present key no longer matches.
- A record past its lifetime, or a lease past its end, opens no route.
- A port that differs from the declaration's port is refused.
- A failed challenge on refresh closes open connections; a mailbox outage closes none while the record is valid; a lapsed record closes its lease and the lease's connections.
- A chain view older than 90 s by the gateway's clock, or dated more than 30 s after it, closes open connections and admits no new one. The gateway's clock must be synchronised (for example by NTP).
- A changed fingerprint closes the lease's connections and starts a new challenge.
- An unproven address receives no more challenges than the rate bound allows.


## Amendment 3, addendum: the signed read of a lease endpoint record

Status: Accepted, decided by the coordinator under Florian's delegation. This extends "Who may read a record" in Amendment 3 and defines the request only. The write side is "Who may store a record".



## Who may read

A mailbox serves a lease's record only to a registered gateway, and only through a signed request.
A gateway counts as registered when its account is in the gateway registry (pallet gateway,
`Gateways`) at the mailbox's finalized head. The registry has no other status, so "active" means
present there, and a gateway that deregisters is refused from the next finalized head on.

### The request

    GET /lease-endpoint-records/{lease_id}
    X-Openinfra-Gateway:  the gateway's account, 64 hex characters (32 bytes)
    X-Openinfra-Block:    a finalized block number, decimal
    X-Openinfra-Signature: 128 hex characters, a 64-byte Ed25519 signature

The signed message is the concatenation of:

    domain       "openinfra/lease-endpoint-get/v1\0"   (32 bytes, ASCII then NUL)
    genesis      32 bytes, the chain's genesis block hash
    mailbox_len  u16 LE, then mailbox_id: ASCII, the mailbox's own configured identifier
                 (the public base URL it is served at, exactly as the operator configures it)
    lease_id     u64 LE
    gateway      32 bytes, the gateway account named in the header
    block        u64 LE, the finalized block named in the header

The signing key is the gateway's transport key, `GatewayRecord.transport_key` in the registry
at the same finalized head (32 bytes, read from the chain, never from the request). The mailbox
verifies the signature with that key, as Ed25519 (RFC 8032). The registry does not name the scheme;
this text does, and a transport key is used only as an Ed25519 public key.

GT1. The request must arrive over https with a verified certificate. This is what protects the read:
whoever captures a request would otherwise receive the provider's address. A mailbox serves plain http
only in dev, and only to a connection that comes from the loopback interface (GT1c: the connection's
address decides, never the Host header, which the client chooses).

GT2. Anyone can become a gateway: registration needs only a bond posted from an account of its
own. Presence in the registry is therefore not a trust decision. It limits who may read a record
to accounts that posted the bond. Nothing holds the bond against them: deregistration returns the whole
bond in the same call, and nothing slashes it. So anyone can read every record for the price of a
short lock-up. The record's own signature remains the only proof that an address is the provider's.
A gateway account is budgeted as well (GT2b): 120 reads a minute per account, counted after the
signature, so one account behind many sources is still bounded.

### The checks, in order

1. The source is inside its per-source budget (120 requests per minute, counted before any other
   check, so the budget answers the same to everyone).
2. The headers parse: the account is 32 bytes, the block is decimal and fits u64.
3. The block is within 16 blocks of the mailbox's finalized head, both sides (no older replay, no
   future-dated request).
4. The account is in `Gateways` at the finalized head, and the signature verifies under its transport
   key over the message above.
5. The lease is live: Active and before its end (the same rule as the PUT).
6. A record is held for the lease and it verifies under the lease provider's present key (a record
   the mailbox holds is re-verified before it is served, so a key change makes it unservable).

If any check 2 to 6 fails, or no record is held, the mailbox answers 404 with a fixed body. Every
refusal (gateway unknown, bad signature, stale block, lease unknown or not live, no record) gets the
same status, headers and body. A chain read that fails answers 503 with a fixed body, whoever asks.

### What the answer reveals

- A gateway that is registered and signs correctly gets the held record bytes (200). The record is
  the provider's signed link between a lease, a key and an address; a copy that someone already holds
  stays verifiable while its signature is valid (as Amendment 3 already says).
- Nobody learns from the answer whether a lease exists, whether a gateway is registered, or which step
  failed. Response timing differs between steps and is not hidden. The gateway lookup and the lease
  lookup are chain reads (three in all, with the present key), so the difference is larger than a map
  read, and the budget in checks 1 and the per-account budget are the bound. Each refusal is logged with
  its reason on the mailbox, never the answer itself (GT3).

### Replay

The message binds the genesis (no other chain), the mailbox identifier (a request for one mailbox is
not valid at another), the lease and the gateway, and a finalized block within 16 blocks (a request
cannot be kept for long). The signature does not stop a replay: whoever captures a request within the
window receives the record the gateway was allowed to read, and with it the provider's address, for
the window. That is why GT1 requires https. Keeping the window short limits the exposure; a new
signature costs the gateway nothing.

### Settled items

1. Settled: the transport key is Ed25519 (written into the text above).
2. Settled: "active" means "present in `Gateways`" (the pallet has no other status, no leaving state).
3. The mailbox identifier: operators configure it; it must be the same string the gateway uses for that
   mailbox. The gateway's configured mailbox list must carry it.
4. The 64-block window and the 120 per minute budget are proposals; set them with the runtime slot time.

## Amendment 4 (Accepted 2026-12-23, decided by the coordinator under Florian's delegation): a gateway changes its endpoint or key in place

A gateway that moved to another address or replaced its transport key had to leave the registry and
register again. In between it did not exist for the readers of the registry.

- `update(endpoint, transport_key)` (`pallet-gateway`, `call_index` 3) replaces both values of a
  registered gateway, signed by its account. An empty endpoint is refused.
- No money moves: the bond stays the one held at registration, even if governance changed the amount
  for new registrations since.
- Everything proven for the old values ends with them. The ownership proof of Amendment 1 is made
  again for the new endpoint and key, and a request signed with the old key fails from the finalized
  block of the change.
- Two gateways can still name the same endpoint or key; readers go by account.

Tests required: only a registered gateway updates, its bond does not move, the new values are the
ones read, and leaving still returns exactly the bond held.

## Known limit: the join's bound (GC16)

The join and the revision store are bounded at 4096 leases per gateway. A declaration is
refused before anything is stored unless its lease's consumer is the one the gateway serves
(GC16), so only that group's tenant can fill the bound. Filling it takes 4096 leases of that
one consumer, ended ones included, because a closed decision for a known lease is kept.

Lease ids are never reused (the scheduling pallet's NextLeaseId only rises, and the lease
pallet never removes a record), so an entry is not freed when its lease ends: the revision
floor stays, as GJ4 requires. The consequence is that a tenant with more than 4096 leases
exhausts its own gateway's join; other tenants are not affected.

This is accepted as a limit. Freeing an entry needs the caller to refuse ended leases before
storage, which changes GR6's order (a withdrawal is recorded first) and is a separate decision.

## Amendment 5 (Proposed): the last hop, from the gateway to the tenant's container

Status: Accepted by the coordinator, 2026-12-24, after the security reads. Numbered 5 because Amendment 4 is taken by #895. Code
for the declaration route may follow; the route stays off until it is configured, and the relay stays off until its own items close. It changes §2 (transport), GR1 and reader rule 5 (ports) and the record format, and it adds
a relay process. Opening any port on a real host is a separate decision for Florian and is not made here.

### Why

§2 says the gateway forwards the TCP stream to the lease's endpoint. Nothing yet carries the bytes from that endpoint
to the tenant's container: the Agent publishes no port for a workload. This amendment defines that path. The public
client reaches the workload through any gateway without authentication, so the preamble does not protect the content
(the tenant's own TLS ends in the workload). It decides who may use the published port, the limits, and when the route closes.

### 1. Who may connect

Being registered is not enough: anyone can register a gateway, and the bond returns on deregistration (GT2).
A connection is admitted only when all of these hold:

- the gateway is the one the TENANT named in the ingress declaration (Amendment 2, §2), and the declaration is checked
  by the Agent with the same rules as the gateway: genesis, the lease's consumer, the composite signature, expiry,
  and the highest revision kept on disk;
- the gateway is registered at the Agent's finalized head, and its transport key in the registry is the key that signed the opening (§3);
- the lease is Active and before its end, and the declaration has not expired.

The declaration reaches the Agent through the lease's mailbox (section 3a), and afterwards only its digest identifies it. A
withdrawal the Agent has not yet seen stays effective until the declaration's expiry, which is at most one day. This
bound is stated, not hidden.

### 2. Transport: plain TCP, with the signed opening

Choice: (b), plain TCP. §2 is amended: the gateway authenticates the connection to the Agent with the signed opening
below, not with TLS. A party on the path can take over an opened connection and sees its metadata (lease, ports,
timing). It gets no more than a public client, because the tenant's own TLS still ends in the workload. The stronger
option (a), TLS 1.3 with the pinned key and the opening also covering the TLS exporter, stays open for the reviewer.

### 3. The opening and the signature

**Byte order: the messages in this section are little-endian. The declaration (Amendment 2) and the records (Amendment 3) are big-endian. Each keeps its own order on purpose.**


P carries two message kinds, told apart by the first byte. Each has its own domain and its own limits. Neither is
ever forwarded to the container.

- `0x01`: the endpoint proof of Amendment 1, unchanged, now answered on P.
- `0x02`: the gateway's opening, 73 bytes, all integers little-endian. The proxy then sends a 32-byte nonce, and the
  gateway answers with its 64-byte signature. Three steps on one connection:

  | step | sender | bytes | content |
  |---|---|---|---|
  | opening | gateway | 1 | `0x02` |
  | opening | gateway | 8 | lease, u64 |
  | opening | gateway | 32 | the gateway's account id: a name to look up in the registry, never a key to verify with |
  | opening | gateway | 32 | declaration digest, SHA-256 of the declaration bytes the gateway holds |
  | nonce | proxy | 32 | fresh random bytes |
  | signature | gateway | 64 | Ed25519 by the gateway's transport key over the message below |

  The message the gateway signs is the concatenation, with no separators:

  | field | bytes |
  |---|---|
  | domain | `openinfra/ingress-preamble/v1` followed by one zero byte (30 bytes) |
  | genesis hash | 32 |
  | gateway account | 32 |
  | provider account | 32 | the provider's account id: a name, never a key to verify with |
  | lease | 8 (u64 LE) |
  | host_port (the address the gateway dialled, which is P) | 2 (u16 LE length) then ASCII bytes, at most 64 |
  | container port C | 2 (u16 LE) |
  | declaration digest | 32 |
  | nonce | 32 |

- Nonce: the proxy chooses the nonce. After the opening it sends 32 fresh random bytes; the gateway signs them.
  A copied opening is useless on any other connection, and the design needs no stored nonces and no block window, so a restart
  changes nothing. The opening itself is accepted only within 5 s.
- The transport key is read from the registry at the Agent's finalized head, never taken from the message.

The proxy checks the signature after the cheap checks (format, length, declaration digest, lease, C = declared port)
and before any chain read beyond the cached view.

### 3a. The declaration reaches the Agent through the lease's mailbox

The gateway cannot be the way the Agent learns a declaration: the gateway finds the public port only in the lease's
record, and that record exists only once the Agent knows the declaration. So the tenant gives the declaration to the
Agent directly, through the mailbox of the lease:

- The tenant's tool signs one declaration per gateway, and renews it. It puts each one in the mailbox of the
  lease on a route of its own, next to the log grant: `/envelopes/{lease_id}/ingress/{slot}`, with slot 0 to 3
  (at most four declarations per lease). The content is sealed to the Agent's key, so the mailbox learns neither
  the gateway's name nor the declaration.
- The frame is the signed bytes `scheme || signature || slot (1) || revision (LE u64) || not_after (LE u64) ||
  sealed`. The signature covers the genesis, the lease, the slot, the revision, not_after and the digest of the
  sealed part, so a frame cannot move to another slot or lease. The frame signature and the PUT signature both
  verify against the lease's consumer, before anything is stored. Any other writer is refused.
- A slot takes a frame only with a revision later than the slot's floor. The floor is kept while the lease lives,
  also after the frame expires, so an old declaration cannot come back. A withdrawal is a later revision of the
  same slot and stays until the lease ends or its not_after, whichever is first; a withdrawal's not_after should
  be the longest the route allows.
- One size limit: 8 KiB per frame, sealed. The sealed declaration is a binary payload with one exact encoding:
  version 1; label_len and label; suffix (16); lease (u64 BE) and port (u16 BE); genesis, account and gateway
  (32 each); revision and expiry (u64 BE); composite_key_len (u16 BE) and the key; signature_len (u16 BE) and the
  signature. Nothing may follow the last field, and any other version or length is refused. Only the Composite65
  key is accepted for a declaration, so the largest declaration (a 63-byte label) is 5564 bytes as a payload and
  stays under the limit once sealed. The composite signature covers the message the declaration defines, and the
  frame signature covers the sealed bytes exactly as they are sent; nothing is re-encoded before it is checked.
  Go and Rust share the vectors. Off by default: the route answers 404 until the mailbox is configured.
- The Agent reads the four slots with its other envelopes. It checks each frame, the cheap checks first and the
  composite signature last: the gateway named, the genesis, the consumer of the lease, the expiry and the revision.
  If two slots name the same gateway, it takes the later revision, keeps the highest revision per (lease, gateway),
  fills its table, opens the port and publishes the record.
- One lease has one container port C: a declaration for another gateway with another port is refused, because the
  record carries one container_port.

Nothing large goes on the public port, and no costly check runs there. The gateway's opening stays 73 bytes.

### 4. Two ports, two fields

The tenant declares the container port C. The Agent chooses the published port P per lease from a configured range.
Record format version 2 (Amendment 3's record is version 1 and an old reader must refuse a version 2 record):
`port` is P, and the signed bytes also carry `container_port` = C. GR1 becomes: the Agent answers a challenge for
(lease, host:port) only when host:port is the one it published for that lease, P. Reader rule 5 becomes: the record's
`port` equals the port in `host_port` and equals P, and `container_port` equals the declaration's port. The gateway
compares C with the declaration before it opens a route.

### 5. The right container, every time (the check itself is done by the Agent, section 9b)

The container id comes from the Agent's own record of the lease, never from a fresh lookup by name. The address must lie
on a workload bridge. After connecting, and before any byte is forwarded, the proxy checks that the same container id is
still running with the same address. A stop, restart or replacement of the container closes all of the lease's connections.

### 6. Closing

The proxy closes the lease's connections at once, and stops accepting, when any of these happens: the lease leaves Active
or passes its end; the tenant stops the workload; the declaration expires or is replaced; the gateway leaves the registry
or changes its key; the Agent's chain view is 20 finalized blocks behind or has made no progress for 60 s. Order: stop
accepting, close connections, then stop the container. Bound: the Agent looks every 5 s; it closes at 20 finalized blocks behind or 60 s without progress.

### 7. Limits

Limits are counted at P, where the source is the gateway and not the visitor. Per-visitor limits stay in the gateway.

- Per lease: at most 64 connections in total, and at most 16 for any one gateway.
- Per Agent: at most 256 connections in total.
- Before the signature is checked: at most 32 pending openings in total and 4 per IPv6 /64 (or per IPv4 address). One relay
  may serve several ports P: these two limits are counted per port, so the callers of one lease take no place of another's.
- An opening must finish within 5 s and must not exceed 256 bytes.
- Endpoint proofs (`0x01`) each cost the Agent a signature with its key, so: at most 4 per address per minute, at most 32
  in total per minute, and at most 8 in progress at a time. A small share of the Agent's work, never more.
- Idle close after 60 s; maximum connection age 15 minutes (the gateway's own limit).
- The registry is read from a cache. There is never one chain read per connection.

### 8. The port

The configured range must not overlap the Agent's other ports, WireGuard's range or the system's ephemeral range. The
proxy binds one configured address, never all addresses. The record is published only once P listens and the container runs;
if P cannot be bound, nothing is published. P is kept on disk across restarts. A P is not given to another lease for one record
lifetime (1 hour).

### 9. A separate process

The Agent holds the provider's key and reaches the Docker API, which is root-equivalent, and it has CAP_NET_ADMIN. A flood on a
public port must not slow its heartbeats, stops or lease confirmations. So the relay is its own small binary, started
from the start with none of those: no provider key, no Docker access, no capability. The Agent gives it the admitted
table over a local socket (the table of section 9a, in full; this list is a summary of it). The Agent can
close one lease or everything. The relay closes everything if it loses the Agent. The challenge proof (`0x01`) is passed to
the Agent, which signs the answer.

### 9a. What the relay holds, and what it may ask

The Agent gives the relay a table, and the relay reads neither the chain nor the registry itself. A line holds: the lease,
P, the container id and address, C, the genesis, the provider account, the host_port as published (byte for byte), the
gateway account, its transport key and the block it was read at, the declaration's digest and expiry, and the lease's end.
The Agent removes a line as soon as any of these changes.

The socket between the Agent and the relay is the new border. The relay runs as a user of its own, neither root nor the
Agent's. The socket's directory is owned by the Agent with the relay's group and is mode 0710, the socket is owned by the
Agent with that group and is mode 0660, and the Agent checks the peer's uid (SO_PEERCRED). One relay at a time, with
bounded messages.

A relay that is taken over can do only this: ask for an endpoint proof of a (lease, P) that the Agent's table holds
(never of text it chooses), and open connections only to the addresses and ports of the table. A firewall rule for the
relay's uid allows nothing else: not the other containers, the host's services, or the metadata addresses.

### 9b. The container check, done by the Agent

The relay has no Docker access. After it connects to the container and before the first byte, it asks the Agent: is lease
L still container X, at address Y, running? The Agent answers from Docker at that moment, not from its table. If there is no
answer within 1 s, the relay closes the connection. The Agent pushes "close lease L" at every stop, restart or replacement.

### 10. Network isolation

The relay reaches the workload bridge from the host side only. The isolation rules of ADR-079 are not loosened. The
workloads must not reach the relay or the host through it. Before any real host, one live test is required in each direction.

### 11. Off by default

The relay runs only when the Agent is started with the relay flag and a lease declares ingress. No port is opened by default.

### Declared port and cost

- The declared container port C is in the tenant's ingress declaration (Amendment 2, §2). The signed spec revision has no such
  field, and this amendment does not add one.
- The workload sees the proxy's address, not the visitor's. Nothing is added to the stream: after the opening and the
  nonce and signature, the bytes pass unchanged in both directions.
- Who pays for public traffic is a money question for Florian. Anyone who can reach P can make the tenant's traffic
  counters rise, within the limits of §7. This amendment defines no charge. Until Florian decides, the metering epoch
  stays empty (ADR-078), so nothing is billed.

### Tests to name before code

A replayed opening; an opening for another lease, port, provider or chain; a registered gateway the tenant did not name; a
deregistered gateway with a connection open; a lease that ends mid-connection; a container stopped whose address was given to
another tenant; an Agent restart; the chain stopping; one gateway trying to take every place; bytes sent straight after the
opening (forwarded once, none lost); no connection to the container before the checks pass.

Also: a declaration larger than 8 KiB in the mailbox; a declaration with one changed byte (the Agent refuses it); a declaration
from another consumer; a withdrawal that arrives in the mailbox before its expiry; a second container port for the same lease;
a relay asking for a proof of a text outside the table; a socket from another uid; a relay that sends bytes to a closed or unknown digest.

### Test vectors

File: `docs/adr/069-amendment-5-vectors.json`. Produced by a script that builds the bytes from the layout above
and signs them with OpenSSL, independently of the Go and Rust code. Inputs are test keys only. Go and Rust must
reproduce every vector byte for byte before any code merges.

## Amendment 6 (Accepted): challenge frame and relay answer

Accepted, decided by the coordinator under the owner's delegation for technical ADRs. Security cleared the relay and gateway side in #1195 at 6bb4595c. The Agent side is not shipped yet, so point 8 is the rule until it is. Refs #54 (gateway nodes).

## Context

Amendment 1 (accepted) proves endpoint ownership with a signed challenge. Two gaps stop it from working through the relay: the gateway's probe had no framing byte that a relay could tell from an opening, and the probe did not sign the challenge, while the Agent's challenge gate refuses unsigned challenges.

## Decision

1. **Framing.** A challenge starts with the kind byte `0x01`. An opening starts with `0x02` and is unchanged. An unknown first byte closes the connection with no answer. A version that does not know `0x01` must never take it for a stream opening.
2. **Frame layout.** `0x01 | gateway account (32) | expires (u64 BE) | message length (u16 BE) | message | gateway signature (64)`. The message length is checked before any allocation and is capped at the longest valid message (146 + 64 bytes).
3. **Message.** `nonce (32) | genesis (32) | provider account (32) | lease (u64 BE) | finalized block (u64 BE) | block hash (32) | address length (u16 BE) | address`. The address is 1 to 64 bytes and must match the length exactly.
4. **Signature.** The gateway signs `domain | gateway account | transport key | expires (u64 BE) | message` with Ed25519, where the domain is `openinfra/gateway-challenge-auth/v2\0`. It is distinct from the opening's domain tag, so a signature for one cannot stand for the other.
5. **Expiry.** The gateway sets `expires` 30 seconds ahead. The relay refuses a frame that is already expired or more than 60 seconds ahead of its own clock, so a provider clock some seconds behind the gateway's still accepts it.
6. **Relay check, then Agent check.** The relay does not trust its own checks alone. It refuses a frame unless: the lease has a line for this gateway account that the relay runs now (not expired, not lost); the frame's address is the host:port that line publishes; the genesis and the provider account match the line; and the gateway's signature verifies under the line's transport key. Only then does it ask the Agent. The Agent does not trust the relay, and checks again: the genesis and the account are its own; the lease is one it runs now; the address is the host:port it published for that lease (not one of its other leases); the expiry is in range; the gateway's transport key is read by the Agent itself from finalized state, and the signature verifies under it; the nonce has not been seen; and its own per-gateway and total limits allow it. Only then does it sign the fixed structure. The relay never holds the Agent's key and never forwards a challenge byte to the container.
7. **Limits.** The frame must arrive within 2 s and the Agent's answer within 3 s. Answers are limited per source prefix (60 a minute), per gateway account (60 a minute) and in total (600 a minute). A refused challenge does not reach the Agent. A frame whose signature the relay has already answered is refused until its own expiry, so a replay spends no share. Empty limiter entries are deleted.
8. **Unknown ops.** An Agent that receives an op it does not know MUST answer `ok: false` with its id and keep the link open. This relay runs with an Agent only when that Agent ships the `answer` op.

## Consequences

- The gateway's probe changes wire format. Probes from an older gateway are closed by the relay, not answered.
- Go and Rust must share the vectors in `internal/gateway/testdata/gateway-auth-go.json`. The Rust side (`challenge_gate.rs`, the v2 message) is a separate patch.

## Tests required

- Relay: a valid challenge is answered and the container is never checked; wrong address, expired, bad signature, unknown lease and unknown first byte all get no answer; the per-source limit holds.
- Gateway: the probe's frame round-trips and the auth vector is pinned.
- Agent (Rust, separate patch): one refusal for each check of point 6 (genesis, account, lease not running, another lease's address, expiry, the gateway's key as the Agent reads it, signature, nonce, limits); an unknown op that keeps the link open (point 8); and a check that is answered in time while a challenge is being signed.
