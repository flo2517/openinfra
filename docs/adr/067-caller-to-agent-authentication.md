# ADR-067: Caller-to-Agent authentication without a Control Plane CA

## Status

Accepted (by the repository owner, 2026-12-21, via the project's decision card, with the recommended answers to Q1 to Q3). Refs #352 (serverless functions, ADR-061 Q9 and §5), #348 (load balancing and autoscaling, ADR-056), #350 (queues, ADR-060), #339 (provider-signed event log).

This ADR decides one question: how an **outside caller** (a tenant, or a client acting for a tenant) proves who it is to a provider Agent, with no Control-Plane-operated CA in the path. It is a design document. It changes no code and lifts no `AGENTS.md` prohibition by itself.

**Numbering note.** `065` is claimed by PR #447 (P2P mesh), `066` by PR #448 (on-demand invocation gate). This file takes `067`, the next free number in open PRs and on `main`.

## Context

### The gap

Today the Agent's mTLS server accepts a client certificate only if it chains to the Control Plane's CA, or matches an allowlisted raw Ed25519 key (ADR-027 §1; the second basis is the precedent in ADR-027 §3, `provider-agent/crates/agent-cli/src/mtls.rs`, `AllowlistClientCertVerifier`). Both paths assume the Control Plane is the enrolment authority.

ADR-043 names the end-state transport as on-chain identity keys, with peers authenticating each other by keys registered on chain (ADR-043 table, "Transport security"). That end state belongs to the ADR-020 mesh gate, which is not accepted.

Three gated designs need a caller to reach an Agent directly, with the Control Plane off the path:

- **Serverless invocation** (ADR-061 §5). The caller sends an encrypted request to the function's Agent. Without caller authentication, no invocation can be accepted (ADR-061 Q9).
- **Queue producers and consumers** (ADR-060 §3). Each must authenticate with its tenant key.
- **Autoscaling and load balancing** (ADR-056). Routing a tenant's traffic to replicas needs the same caller check at the entry point. Replica-to-replica traffic is a different case, covered by the mesh (ADR-065, ADR-020).

### Keys that already exist on chain

- **Tenants hold chain-compatible keys.** ADR-045 §1 makes the lease's `consumer` a real on-chain account, signed with Ed25519 or Sr25519 (`MultiSignature`). ADR-045 Amendment 1 requires consumer-signed envelopes.
- **Providers hold on-chain keys.** The provider account signs provider extrinsics (ADR-044 §2), and the Agent's own key is what it signs with.
- **Long-lived identities** take the composite Ed25519 + ML-DSA-65 signature (ADR-050 §1). Stored encryption takes the hybrid X25519MLKEM768 KEM (ADR-048 §2, ADR-050 §2).

## Decision

### 1. Two separate checks

An invocation or request to an Agent passes two checks, in this order:

1. **Transport: the Agent is who the chain says it is.** The caller connects to an address and key read from finalized chain state (ADR-045 §3 pattern). The Agent presents a self-signed TLS certificate whose public key is the one registered for that provider on chain. The caller pins that key. No CA is involved.
2. **Request: the caller is who the lease says it is.** Each request carries a signature by the caller's key over the request body, the lease id, a nonce and an expiry. The Agent verifies the signature, then checks on finalized chain state that the key belongs to the lease's `consumer`. A request from any other key is refused before any container is created.
For queues only, Amendment 3 (Proposed) changes which lease and which key count: see there.

Transport authenticates the Agent to the caller. Request signing authenticates the caller to the Agent. Neither depends on the Control Plane.

### 2. Algorithms

- Ed25519 or Sr25519 for the request signature and the chain-registered key, as ADR-045 already allows. No NIST curve (`AGENTS.md`, ADR-048).
- Where the caller's key is long-lived, the composite Ed25519 + ML-DSA-65 signature (ADR-050 §1) is used. A composite with one component stripped is refused.
- The transport certificate uses Ed25519. TLS must not accept a P-256, P-384 or P-521 key on any path (ADR-048).
- Any encrypted body uses the ADR-045 §3 HPKE envelope, with the hybrid X25519MLKEM768 KEM (ADR-050 §2), never X25519 alone.

### 3. Replay and freshness

- Each request has a per-caller nonce and an expiry. The Agent records accepted nonces for the lease until expiry, then discards them.
- A request outside its expiry, or with a repeated nonce, is refused. This is the same idempotency rule as ADR-061 §4.

### 4. Revocation

- A consumer key that is revoked on chain, or a lease that leaves `Active`, is refused on the next check. The Agent reads finalized state, so no Control Plane push is needed.
- Rotation of a caller key follows ADR-049 §4.

### 5. Shared and separate parts

| Part | Shared by | Notes |
|---|---|---|
| Transport: Agent key pinned from chain (§1.1) | Serverless (ADR-061), queues (ADR-060), autoscaling entry points (ADR-056) | One primitive. Peer traffic between replicas uses the mesh instead (ADR-065). |
| Request signature and consumer check (§1.2) | Serverless, queues, load balancer entry | Same rule for each: the signer must be the lease consumer. Queues: Amendment 3 (Proposed). |
| Nonce and expiry (§3) | Serverless, queues | Each consumer keeps its own nonce set. |
| Event log signing (#339, K9) | Not shared as a caller check | Provider-signed events are written by the Agent, not received from a caller. It reuses the key registration only. |

Autoscaling's replica-to-replica traffic and gateway-to-replica traffic are **not** caller authentication. They stay under the ADR-020 mesh scope and ADR-065.

### 6. What this ADR does not decide

- The mesh and peer-to-peer key exchange (ADR-020, ADR-065).
- Gateway design (#54). A gateway, if accepted later, is an untrusted relay that cannot sign for a caller (ADR-061 §5).
- Stored key encryption and the hybrid KEM parameters beyond ADR-048 and ADR-050.
- The TEE question (ADR-022).

## Amendment 1: audience, method and restart fence (Accepted, 2026-12-21)

Added during review of the implementation (PR #466). It strengthens §1.2 and §3 and does not change the two-check design.

- **Audience.** The signed message also covers the receiving Agent's provider account. A request for one Agent cannot be replayed to another.
- **Method.** The signed message also covers the RPC or method name (1 to 64 bytes). A request for one method cannot be replayed as another.
- **Lease owner.** The Agent refuses a lease whose provider is not its own, on top of the consumer check.
- **Restart fence.** The nonce cache is in memory. A request whose latest possible issue time (`expires_at` minus the maximum TTL) is before the Agent's start is refused. This covers the nonces lost at restart, without persistence. The cost is that requests issued in the TTL window before a restart are refused, and the caller retries.

Status: Accepted by the repository owner, 2026-12-21, via the project's decision card.

## Amendment 2: the tenant listener (Accepted, 2026-12-22)

Status: Accepted by the repository owner, 2026-12-22, via the project's decision card (answer: yes to
the tenant port). The listener stays off by default, and the repository owner's own machine and
router stay closed. The code is ready and off by default; the security review of the
caller-authentication pass covered it.

**Context.** §1 requires the caller to pin the Agent's key, and it needs the Agent to present a
certificate carrying that key. The Agent's Portal listener requires a client certificate on every
connection (`mtls.rs`), so a tenant with no Portal certificate is refused at the TLS layer before the
request gate runs. A tenant needs an endpoint of its own.

**Decision.** The Agent serves a second listener, the tenant listener:
1. **Off by default.** The operator sets `tenant_listener.enabled` and an address. Without both, no port opens.
2. **Certificate.** Self-signed, built from the provider Ed25519 key (the key registered on chain).
   It is valid for a bounded time (`certificate_days`, at most 365) and is rebuilt when the Agent starts.
3. **TLS 1.3 only, no client certificate, no plaintext mode.** The Portal listener keeps its
   mandatory client certificate, unchanged.
4. **Only tenant RPCs are mounted.** The listener serves `TENANT_RPCS` and no other service, so a
   Portal or validator method does not exist on this port. Every call still passes the ADR-067
   request gate (§2), and the gate's refusals stay generic.
5. **Limits, because anyone can reach the port:**
   - handshakes in progress are capped (`max_handshakes`, default 32); a handshake that does not
     finish within `handshake_timeout_secs` (default 10) is dropped;
   - the request body is capped (`max_request_bytes`, default 1 MiB);
   - each source (IPv6 /64, or IPv4) may send `requests_per_minute` requests (default 120), with a
     bounded table;
   - connections are capped in total (`max_connections`, default 256) and per source
     (`max_connections_per_source`, default 8); a connection over either cap is dropped before TLS;
   - a connection with no traffic for `idle_timeout_secs` (default 60) is closed.

**Consequences.** The tenant listener is the first Agent port open to unauthenticated peers. Its
security review belongs with the caller-authentication pass. Storage (ADR-068) and the Portal
listener are unchanged.

**Rules for the tenant listener.**
- R1. The gate reads no more than 1 MiB of a body. It checks the source's lockout and the caller headers before any read.
- R2. Pre-authentication body reads are capped in number (32 at once) and each connection holds at most 16 HTTP/2 streams, with a 30 s request limit.
- R3. The rate budget is applied before the gate, so unsigned requests spend it.
- R4. A failure table that is full refuses sources it does not hold, until a window expires.
- R5. Each caller header is sent once; the lease and expiry are digits only.
- R6. A function runs the lease the signature names. A body naming another lease is refused.
- R7. Handshakes in progress are capped, each handshake has a timeout, and connections are capped in total and per source, with an idle timeout.
- R8. TLS 1.3 only, because the provider key also signs handshakes. The certificate is rebuilt before it expires; a restart is the only rebuild in this build, and the certificate is valid for at most 365 days.

- R9. The failure table's limits. A source that passed a full check within the last 4 hours is known:
  it keeps its own failure record, and no shared prefix record applies to it. Unknown sources hold only
  part of the pre-authentication read slots, so known sources keep a free slot. Under a flood from many
  prefixes the global budget of failed checks is spent each second, and then a tenant's first request
  from an address it has not used before is refused until the budget has room. Known sources keep
  reading while the budget is spent.

Open for review: the bound on unknown sources (R4) and the handshake pool (R7).

Residual limits, recorded for the owner's decision on the port (not fixed by this amendment):

- L1. The layer order (G5) must be settled before the listener can be enabled.
- L2. The handshake pool is global. A few sources that open connections and stay silent can keep it full,
  and new tenants are then dropped. The caps protect the Agent; they do not guarantee the port's availability.
- L3. The provider's chain key is also the TLS key, so it signs handshake data that peers influence. TLS 1.3
  only is a hard rule of this amendment. The key is held as PEM text and is not wiped.
- L4. R8 states a certificate of at most 365 days. The review found the build issues a 30-day certificate
  at start. The two must agree before the listener is enabled, and an Agent that outlives its certificate
  must rebuild it.

## Tests required

These run without the Control Plane process, so they prove the independence claim.

- **A1, Control Plane down.** A signed request to an Agent is accepted and answered with the Control Plane stopped.
- **A2, pinned key.** A caller that pins the wrong Agent key refuses the connection before sending the body.
- **A3, non-consumer.** A validly signed request from a key that is not the lease's `consumer` is refused, and no container is created.
- **A4, expired or replayed.** An expired request, and a repeated nonce, are each refused.
- **A5, revoked.** A revoked key or a lease that is no longer `Active` is refused on the next request.
- **A6, algorithms.** A P-256, P-384 or P-521 key or signature is refused in every path. A composite with one component stripped is refused.
- **A7, no CA.** The transport handshake succeeds with no CA certificate installed on the caller.

## Consequences

- **Positive.** Caller authentication stops depending on the Control Plane, which moves the design toward ADR-043's end state. The primitive is shared by serverless, queues and the load-balancer entry point, so it is designed once.
- **Negative.** The Agent must read finalized chain state on each check, which adds read load. The caller must pin a key, so key distribution is a new job for SDKs and the CLI (ADR-062).
- **Blocked.** Serverless invocation (ADR-061 Stage 2) stays blocked until this ADR is accepted and ADR-066 is accepted. Autoscaling entry points and queues need the same decision.

## Open questions for the accepting reviewer

**Q1. Read cost.** Should the Agent cache finalized lease and key state for a bounded time? Recommendation: yes, for at most one finalized block, with the cache refused past expiry.

**Q2. Which key type for tenants by default.** Recommendation: Ed25519 for the request signature, and composite only for a long-lived tenant identity, per ADR-050.

**Q3. Gateway relay.** Recommendation: a gateway may forward the signed request unchanged and may not add or remove a signature.

## Verification

- Checked on `main`: `docs/adr/027-mtls-pki-enrollment-rotation-revocation.md` (§1, §3 allowlist), `docs/adr/043-control-plane-optional-end-state.md` (transport row), `docs/adr/045-tenant-identity-and-spec-delivery.md` (§1, §3, Amendment 1), `docs/adr/061-serverless-functions.md` (§5, Q9), `docs/adr/060-queues-and-pubsub.md` (§3), `docs/adr/056-load-balancing-and-autoscaling.md` (§214 peer note).
- `AGENTS.md` cryptography and identity rules applied.
- Open PR numbers checked: `065` (#447), `066` (#448), `067` unclaimed.
- Documentation only. No build or test was run because no code changed.
- Not verified: how `mtls.rs` pins raw keys in practice beyond the allowlist described in ADR-027.

## Amendment 3: queues, reads and acks under the queue owner's lease (Proposed, 2026-12-26)

Status: **Proposed**. Not decided. Florian decides the security posture; this text is for review only. Scope: queues (ADR-060) only.

**What changes.** For a queue, a read, an ack, a dead-letter read and a dead-letter list are authenticated as follows, instead of the rule in §1.2:

- The lease named in the request must be live on this provider and its `consumer` must be the queue's owner (the account in the queue's signed policy, which the on-chain commitment covers).
- The request must be signed by a key that is on the queue's consumer list in the finalized current policy. The key does not have to be the lease's consumer.
- The signature, nonce, expiry and replay checks are unchanged, and each is still checked in the order of §1.2 (lease, then key in force, then signature, then replay record). A caller that is not on the list is refused before the replay record is written.

**What gets weaker.** A listed reader can read and ack a queue without holding a lease of its own. Someone other than the lease's consumer can therefore use the owner's node for that queue, only while that key stays on the list, and only for that queue. Removing the key from the list ends it on the next check, as §1.2 already does for a revoked key.

**What does not change.** Appends (producer side) are not changed by this amendment. A key that is not listed is refused. The lease must be live here and belong to the owner, so a lease that has ended, or that belongs to a third party, is refused. The Agent and the node still hold no Control Plane authority, and no chain write is added. Other kinds of workload keep the §1.2 rule unchanged.

**Open question for the security review (not changed here).** An Append accepts any known live lease; the producer list is the real access check. So a listed producer could send with a lease that belongs to someone else. Whether an Append should also require the lease to belong to the queue owner is the same question, and is not decided by this amendment.

**Tests this amendment requires** (ADR-060 Amendment 2, E4, restated): a listed reader reads and acks under the owner's lease; a caller not on the list is refused before the replay record; a listed caller with a third party's lease is refused; a listed caller with an ended lease is refused; a reader removed from the list is refused on the next check.

