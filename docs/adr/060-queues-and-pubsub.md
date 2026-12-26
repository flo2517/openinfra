# ADR-060: Decentralized message queues and pub/sub (SQS and SNS equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). This acceptance does not authorize implementation: the queue store still needs its own gate ADR under ADR-012 §6. Refs #351.

It is not one of the gates named in ADR-012 §6 or ADR-043 §5. It answers issue #351, which asks for an
ADR covering a message queue replicated across several providers with at-least-once delivery, a
visibility timeout, dead-letter queues, pub/sub with HTTP subscriptions, producer and consumer
authentication with tenant keys, and per-message billing through escrow or streaming (#51). Issue #351
sits under the P4 AWS-equivalent track (#255).

**Numbering note.** `060` follows ADR-051 (Proposed) in the requester's assignment. ADR-052 through
ADR-059 are not on `origin/main` (checked in the worktree at `645b49f`). Whether any of them is claimed
by an open pull request was not verified (`gh pr list` returned no output in this session).

## Context

### What #351 asks

The issue lists four items under "À faire" and two acceptance criteria:

1. An ADR for a message queue replicated across providers (a replicated log), at-least-once delivery,
   a visibility timeout and dead-letter queues.
2. Pub/sub with HTTP subscriptions and a queue.
3. Producer and consumer authentication with the tenant's keys.
4. Per-message billing through escrow or streaming (#51).

Acceptance criteria: (a) no validated message is lost when a queue provider is killed; (b) throughput
and latency are measured and documented.

### What exists today, read from source

Every reference below was checked in the worktree at `645b49f`.

- **No message queue or pub/sub exists.** There is no Redis Pub/Sub, Redis Streams or Redis list usage
  in `control-plane/`: `grep` for `.Publish(`, `XADD`, `XRead`, `.Subscribe(` and `PSubscribe` returns
  only unrelated `repository.Publish` calls (for example `control-plane/cmd/frontendrelease/main.go:357`).
  Redis holds only reconstructible heartbeat and cache state (ADR-005; `control-plane/internal/providerjoin/redis.go`,
  `control-plane/internal/agentmanager/directory.go`).
- **The only durable work queue is PostgreSQL.** The workload orchestrator claims rows with
  `FOR UPDATE SKIP LOCKED` in `control-plane/internal/workloadapi/postgres.go:377-387` (`ClaimNext`). This is
  an internal job queue of the authoritative Control Plane database, not a tenant-facing queue, and it is
  not replicated across operators.
- **The Provider Agent has no durable queue.** `provider-agent/crates/agent-chain/src/source_light.rs:154`
  uses an in-memory `mpsc::unbounded_channel` for smoldot commands. No durable message structure was found
  in `provider-agent/crates/`.
- **A mailbox service already exists** (ADR-045 §4, Amendment 1). Its package doc is
  `control-plane/internal/mailbox/mailbox.go:1-68`. It offers `PutEnvelope` and `GetEnvelope` only; a Put
  needs the finalized lease consumer's signature (`mailbox.go:19-22`, `:27-36`, `control-plane/internal/envelopesig`);
  a message is capped at `MaxEnvelopeBytes = 256 * 1024` (`mailbox.go:106`); and the store is in memory:
  `type Store struct { envelopes map[uint64][]byte }` (`mailbox.go:196-198`, `NewStore` at `:203`). A held
  envelope is deleted on chain observation, not on consumption (`mailbox.go:61-66`, `SweepOnce` at `:606`).
  The command is `control-plane/cmd/mailbox/main.go`, with a 30 s sweep default (`:65`).
- **An append-only signed log exists** (ADR-039). `control-plane/internal/eventlog/eventlog.go`:
  `Entry` at `:62`, `CoreBytes` (domain-separated canonical bytes) at `:98`, `EventID` at `:113`,
  `Signer` at `:180`, `Sign` at `:189`, `VerifyChain` at `:250`. The table is
  `control-plane/migrations/000024_event_log.sql:43` (`event_log`), with `:102` (`event_log_rejections`)
  and `:130` (`event_log_witness_acks`). `control-plane/internal/eventlog/postgres.go` appends and exports
  rows (`:84`, `:112`, `:257`), and `Prune` is at `:377`. This log is stored in the Control Plane's
  PostgreSQL, which is the authority ADR-043 removes.
- **A hybrid KEM exists, unused by queues.** `control-plane/internal/hybridkem/doc.go` documents HPKE base
  mode over X-Wing (ML-KEM-768 + X25519, KEM id `0x647a`, ChaCha20-Poly1305), with a Rust mirror at
  `provider-agent/crates/agent-chain/src/hybridkem.rs`. This is the ADR-050 §2 construction.
- **A non-hybrid envelope encryption helper exists, not wired.** `control-plane/internal/eventlog/encryption.go:15-24`
  uses X25519 + AES-256-GCM. Its own doc says no real write path calls it (`:31-39`). It does not satisfy
  ADR-050 §2, which forbids new stored encryption that is X25519-only.
- **The wire contract has a dormant envelope.** `protocol/proto/openinfra/shared/v1/shared.proto:196`
  defines `EventEnvelope`, with no real consumer. `SubscribeEvents` exists as a Control Plane gRPC streaming
  export (`protocol/proto/openinfra/controlplane/v1/control_plane.proto:56`, implemented at
  `control-plane/internal/providerjoin/subscribeevents.go:26`). It is a witness export, not a tenant pub/sub.
- **Redis is not a durable store.** ADR-005 and ADR-039 keep Redis reconstructible only.

### What the kill test requires (ADR-043 §2)

ADR-043 §2 defines K1–K9 as the definition of done for a Control-Plane-optional network: a flow passes
only if it works with no Control Plane or Portal process running. A message queue is a new tenant-facing
flow that does not exist yet, so ADR-043 does not list it. This ADR must be judged against the same
test. The ADR adds two candidate rows for the accepting reviewer (see Decision §9), without amending ADR-043.

### Why a naive design fails

- **Queue through the Control Plane**: the Control Plane becomes a required party for every send and
  receive. That violates ADR-043 §1 ("not on any required path") and ADR-043 §2 (K1–K9).
- **Queue as the existing mailbox service**: the mailbox is in memory (`mailbox.go:196-198`), so it loses
  every message on restart, and it deletes on chain observation rather than on consumption. Neither
  property matches a queue, and one operator running it is a single point of loss, which breaks
  acceptance criterion (a).
- **Queue in a new database**: `AGENTS.md` prohibits another database until its ADR-012 §6 gate is
  accepted, and ADR-039 §10 shows the pattern for a single additive table. A queue replicated across
  providers is not an additive table on one Control Plane instance. Its store is gated (Out of scope).

## Decision

### 1. Vocabulary

| Term | Meaning in this ADR |
|---|---|
| **Queue** | A named, append-only, replicated log of tenant-signed, tenant-encrypted messages, with consumer leases (visibility timeouts). |
| **Topic** | A named fan-out point: a producer appends once, and each subscription receives the messages through its own cursor on that topic's log. |
| **Queue node** | An independently operated process that stores replicas of queue logs. It is a new role; see §8 and Open question 9. It is not the Control Plane, not the mailbox command, and not a Portal. |
| **Subscription** | A consumer's named cursor on a topic, plus an optional HTTP push target. |
| **Push relay** | An optional, untrusted process that forwards ciphertext to an HTTP endpoint. It holds no keys and has no authority (§6). |

### 2. Queue model: a replicated, signed, hash-chained log

The queue reuses the ADR-039 event-log discipline. It does not invent a new replay or ordering scheme
(ADR-012 §4, "replay protection").

- **Entry.** Each message is an entry of the form `QueueEntry { queue_id, producer_key, sequence,
  prev_entry_hash, ciphertext, payload_hash, deadline, signature }`. `sequence` is monotonic per
  `(queue_id, producer_key)`. `prev_entry_hash` hash-chains that producer's entries so a replica can prove
  it holds a complete, unmodified run. The canonical bytes follow the domain-separated encoding of
  `control-plane/internal/eventlog/eventlog.go:98-113`, with a new domain string. They are not a protobuf
  marshal, so Go and Rust agree byte for byte.
- **Deterministic message id.** `message_id = sha256(domain || queue_id || producer_key || sequence ||
  payload_hash)`. Two replicas that received the same message compute the same id without coordination.
  Duplicates are rejected, never merged.
- **Plaintext is never seen by a queue node.** `ciphertext` is an HPKE (X-Wing, ADR-050 §2) seal to the
  consumer's published hybrid key, with `info` bound to `queue_id` and `message_id`, following the
  `EnvelopeInfo` pattern (`control-plane/internal/hybridkem/envelope_info.go`). `payload_hash` commits to
  the plaintext, as ADR-012 §3 requires.
- **Ordering.** FIFO only within a message group, which is `(queue_id, producer_key, group)`. There is no
  global order across queues or producers. Cross-subject causality is expressed by a chain anchor where
  one exists (§4), never by wall-clock time (ADR-012 §4).
- **Deadlines are block-based.** `deadline` and every visibility timeout are expressed in finalized block
  numbers, not wall-clock time, to follow ADR-012 §4's "deadline" rule. The concrete unit is an open question.

### 3. Producers and consumers authenticate with tenant keys

- **Producers.** Each append is signed by the producer's long-lived tenant key. Per ADR-050 §1 and §3, a
  long-lived tenant identity signs with the composite Ed25519 + ML-DSA-65 signature, and both components
  must verify. Ed25519 alone is not accepted for a tenant's long-lived key. Batching (Open question 8)
  keeps the ML-DSA signature cost off the per-message path.
- **Consumers.** A consumer's receive, acknowledge, extend-lease and subscribe requests are signed by its
  own tenant key, with `(subject, nonce, deadline)`, the replay shape required by ADR-012 §4. A queue node
  refuses any unsigned or stale request.
- **Producer squatting is refused.** An append is accepted only with a valid producer signature, as the
  consumer-signed PutEnvelope rule of ADR-045 Amendment 1 does for the mailbox. First-write-wins from any
  unauthenticated party is not allowed.
- **Chain-verified identity where a chain fact exists.** A tenant's public key is checked against the
  finalized account that owns the queue, where the queue is bound to one. Queue ownership metadata goes
  on chain only as a commitment (§5).
- **Transport.** Client-to-node connections use TLS 1.3 with the X25519MLKEM768 hybrid group and no NIST
  curve (ADR-048 §2). A node never accepts P-256 or P-384 key agreement, signature or certificate (ADR-048 §5).

### 4. Replication, durability and the "no loss on kill" criterion

- **Replica set.** A queue is stored on `R` queue nodes operated by at least three independent operators.
  The default is `R = 5` and a write quorum of `W = 3` (Open question 6). A message is acknowledged to the
  producer only after `W` replicas have durably stored it.
- **Survival.** A queue survives the loss of any `R − W` replicas (two of five by default). Acceptance
  criterion (a) is tested by killing replicas (Tests required, row T1). If fewer than `W` replicas answer,
  the operation returns an explicit `degraded-quorum` error. It never reports success. This is the
  degraded-reporting rule of ADR-012 §2 and `AGENTS.md`.
- **Leaderless append (recommended).** Appends are leaderless quorum writes, not writes through a queue
  leader, because a leader is a new single point of authority. Whether to use a leader is open (Open
  question 7).
- **Anchoring.** A queue node may publish a signed Merkle root of a window of entries as an on-chain
  commitment (hash only, ADR-012 §3). This is optional, cost-bearing (ADR-046), and not needed for delivery.
- **Storage.** Queue nodes keep their log as local append-only files on the node. They do not use
  PostgreSQL. A queue store is a new storage mechanism, so it is gated (Out of scope).

### 5. What may go on chain

Only hashes and commitments (ADR-012 §3). The only permitted on-chain items are:

- the queue commitment: `hash(queue_id || owner_account || replica_set_commitment || policy_hash)`;
- optional window Merkle roots (§4).

Messages, consumer identities beyond the account already on chain, subscriber endpoints, and any metadata
that identifies a tenant never go on chain. Endpoints are not stored on chain (ADR-045 §4 rejects
on-chain provider addresses). Replica discovery reuses provider public keys already in
`pallet-provider-registry`, and endpoints travel as bounded locators, as ADR-045 §4 does for mailboxes.
Any pallet storage for queues needs its own runtime gate (Open question 10).

### 6. Pub/sub with HTTP subscriptions

- **Pull is the primary path.** A subscriber pulls from the topic log with its own signed cursor (§3). Pull
  needs no inbound connectivity and no HTTP endpoint, which avoids a push fan-out.
- **HTTP push is an optional relay.** A subscription may name an HTTP endpoint. A push relay (any operator
  may run one) forwards ciphertext only. It holds no keys, cannot decrypt, and cannot forge: the subscriber
  verifies every message itself. The relay's only power is to withhold, which the visibility timeout covers.
- **Endpoint validation.** A push target must be `https`, must not resolve to a private, loopback,
  link-local or metadata address, and must be re-validated on every connection to block DNS rebinding.
  An endpoint that fails this check is refused at subscribe time and again at push time.
- **Fan-out cost.** Each subscription receives its own ciphertext under its own key, so fan-out cost is
  linear in the number of subscriptions. Pricing and bounds for fan-out are open (Open question 9).

### 7. Consumption, visibility timeout and dead letters

- **Receive** sets a consumer lease on a message until a block deadline. The lease is a signed consumer
  entry appended to the log (§2 shape), not a lock held by a node.
- **Acknowledge** appends a signed acknowledgement that the consumer observed the message.
- **Redelivery.** An unacknowledged message becomes visible again when its lease deadline passes.
  Redelivery is by design, and it is the cause of duplicates.
- **At-least-once** (recommended). Every consumer must be idempotent on `message_id` (§2). Exactly-once
  is not promised, because removing duplicates during a replica partition needs coordination the design
  avoids (Open question 1).
- **Dead letters.** After `max_receives` deliveries (default 5, Open question 4), the message is moved to a
  dead-letter queue (a normal queue with its own id and retention). The move is a signed log entry, not a
  deletion.
- **Retention.** Messages expire after a bounded retention window (Open question 3). Expiry and erasure
  are described in §10.

### 8. Where queue nodes run

Queue nodes are a new, separately deployed role, not the Provider Agent's workload-execution role and not
the mailbox command. Each node is an independent operator's process, holds its own long-lived identity
(composite, ADR-050 §1), and has no Control Plane credential, origin or dependency. A provider may run a
queue node alongside its Agent. The two processes share no authority. Whether this role belongs in a
separate binary or in the Agent is Open question 9.

### 9. Kill-test rows (proposal; ADR-043 unchanged)

This ADR proposes two rows for ADR-043 §2, to be adopted or rejected by the accepting reviewer:

| # | Flow | Passes when |
|---|---|---|
| K10 | Queue send and receive | A tenant sends a message, a consumer receives, processes and acknowledges it, with no Control Plane or Portal process running, and survives the loss of `R − W` queue nodes |
| K11 | Pub/sub fan-out | A topic delivers the same message to two subscriptions, one pull and one HTTP push via a relay, with no Control Plane or Portal process running |

Queues and pub/sub pass the kill test only when they carry no Control Plane credential and do not depend
on the mailbox command, which is a Portal-style deployment.

### 10. Erasure and privacy

- Message payloads are tenant data (ADR-012 §3, "encrypted, tenant-scoped, erasable"). They are sealed
  end to end to the consumer's hybrid key, so a queue node holds ciphertext it cannot read.
- Erasure is by key destruction where possible: a consumer that destroys its HPKE private key makes every
  replica's ciphertext unreadable (ADR-012 §4). Replicas that still hold ciphertext after retention expiry
  must delete it, but deletion cannot be proved and the design does not rely on it.
- Queue names, sizes, timing and the number of messages are metadata visible to queue nodes. Padding and
  size bucketing are out of scope here and listed in Open question 5.

### 11. Staged rollout and rollback (ADR-012 §7)

- **Stage Q0 (no service).** Canonical encoding, test vectors shared by Go and Rust, and a specification
  of the signed request and lease shapes. No node runs.
- **Stage Q1 (single operator, testnet).** One queue node, one replica, a fixed `W = R = 1`. It proves
  the protocol, not durability. Clearly labelled as non-durable in its docs and dashboard, per the
  degraded-reporting rule.
- **Stage Q2 (three or more operators, testnet).** `R = 5, W = 3`, with replica kill tests (T1–T3).
  Acceptance criterion (a) must pass here.
- **Stage Q3 (pub/sub and push relay).** Adds topics, subscriptions and the optional HTTP push relay.
- **Stage Q4 (billing).** Adds per-message metering through escrow (ADR-029), with streaming (#51) later.
- **Rollback.** Each stage keeps its predecessor operable for one release. A queue can be drained (no new
  appends, existing messages delivered until retention expires) and retired without touching chain state.
  No message acknowledged at quorum is lost by a rollback. Disabling a queue must not change any on-chain
  fact, because queues add none beyond §5.

## Threat model

New exposure a queue creates, beyond ADR-012 §2:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Queue node withholds or drops a message | Message never delivered | Quorum acknowledgement (`W`); visibility timeout; consumer retry; detection by hash-chain gap (§2) |
| Queue node reads or alters payloads | Tenant data exposed or changed | End-to-end HPKE seal; `payload_hash` commitment; signature verification by the consumer |
| Producer squatting (a stranger appends to a tenant's queue) | Planted or conflicting messages | Append requires the producer's signature (§3); ADR-045 Amendment 1 rule |
| Replay of a producer append or consumer request | Duplicate or stale effect | Per-producer monotonic sequence; `(subject, nonce, deadline)` on consumer requests (ADR-012 §4) |
| Duplicate delivery after redelivery or partition | Double processing | At-least-once is documented; consumers are idempotent on `message_id` |
| Message reordering across replicas | Wrong processing order | FIFO only per message group; hash-chain per producer; no wall-clock ordering |
| Poison message retried forever | Consumer blocked | Amendment 5: the consumer's record counts handovers and dead-letters at `max_receives`; the node checks the entry hash and refuses a dead-letter after an ack |
| Consumer acknowledges without processing | Message lost to the application | Acknowledgement is the consumer's own signed claim; the tenant owns the failure of its own consumer |
| Push relay forges or reads a message | Subscriber misled or exposed | Relay holds no keys; subscriber verifies signature and hash; relay may only withhold |
| SSRF through an HTTP subscription | Relay reaches internal services or cloud metadata | `https` only; private, loopback, link-local and metadata ranges refused; re-validated per connection |
| Queue or subscription flooding (spam) | Storage and fan-out exhaustion | Deposits and per-account bounds from ADR-046 §3–§4; retention bound; per-queue quotas |
| Metadata leakage (sizes, timing, queue names) | Tenant activity correlated by any queue node | Stated, not solved; Open question 5 |
| Operator collusion across replicas | Coordinated withholding or rewriting of a queue's log | Independent operators (`R` replicas across three or more operators); detection by witnesses (ADR-039 §9); not fully solved (ADR-012 §2) |
| Quantum harvest of ciphertext | Later decryption of stored messages | Hybrid X-Wing HPKE from day one (ADR-050 §2); no X25519-only path |
| Replica keeps ciphertext after retention | Data outlives its retention | Key destruction is the erasure mechanism (§10); deletion is best effort and not relied on |
| Control Plane reintroduced as required relay | Violates ADR-043 | Kill-test rows K10 and K11 (§9) forbid it; no Control Plane credential is granted to a queue node |

## Tests required

A future implementation must pass these. Each is a separate test, not a combined check.

1. **T1 — no loss on kill (acceptance (a)).** With `R = 5, W = 3` across three operators, kill any two
   replicas after a quorum ack. Every acknowledged message is delivered exactly once or more, and none is lost.
2. **T2 — degraded quorum is explicit.** With three or more replicas unavailable, a send returns
   `degraded-quorum` and never success. A test asserts the error and the absence of a partial ack.
3. **T3 — kill-test K10 without a Control Plane.** Start no Control Plane process and no Portal. A tenant
   sends, a consumer receives, processes and acknowledges. The test fails if any Control Plane address is
   contacted.
4. **T4 — node cannot read payloads.** A queue node's stored bytes contain no plaintext. The test seals a
   known plaintext and greps the node's files and logs for it.
5. **T5 — composite signature requires both components.** A producer signature with the Ed25519 component
   stripped, or with the ML-DSA component stripped, is refused. Both components individually replayed as
   stand-alone signatures are refused.
6. **T6 — producer squatting refused.** An append without a valid producer signature, or signed by another
   key, is refused and recorded in a rejection log, not silently dropped.
7. **T7 — replay and duplicate.** A replayed producer append is refused by sequence. A consumer request
   with a stale deadline or a reused nonce is refused.
8. **T8 — block-deadline visibility timeout.** A received but unacknowledged message becomes visible again
   exactly when its block deadline passes, and not earlier. The test uses block numbers, not wall time.
9. **T9 — dead letter after `max_receives`.** A message that is never acknowledged moves to the dead-letter
   queue after the configured count, as a signed log entry, and is not deleted.
10. **T10 — FIFO per group.** Two messages in one group are delivered in sequence order; no order is promised
    across groups or queues.
11. **T11 — hash-chain gap detection.** A replica missing an entry in a producer's chain is detected, and a
    reordered chain is rejected by `VerifyChain`-style verification.
12. **T12 — retention and erasure.** After the retention window, the replica deletes the ciphertext. After
    key destruction, the remaining ciphertext is unreadable.
13. **T13 — on-chain content is hashes only.** The chain-facing write for a queue carries only the commitment
    of §5, never a message, a subscriber endpoint or a tenant identifier.
14. **T14 — no NIST curve.** The transport and the signatures reject P-256 and P-384 key agreement,
    signature and certificate (ADR-048 §5), and a dependency check fails if one is added.
15. **T15 — SSRF refusal.** A subscription to a private, loopback, link-local or metadata address is refused
    at subscribe time, and again when the target re-resolves to such an address at push time (DNS rebinding).
16. **T16 — push relay is ciphertext-only.** A relay that alters a message is detected by the subscriber's
    signature and hash check, and the relay cannot decrypt.
17. **T17 — cross-language vectors.** Go and Rust produce byte-identical canonical entry bytes and
    `message_id`, pinned by committed vectors, as `control-plane/internal/hybridkem/vectors_test.go` does
    for the envelope.
18. **T18 — throughput and latency measured.** Acceptance (b): a benchmark records send and receive throughput
    and p50/p99 latency for a stated message size and replica count, and the result is committed as
    documentation. A missing measurement fails the test.
19. **T19 — rollback keeps acknowledged messages.** Drain and retire a queue; every message acknowledged at
    quorum before the rollback is still delivered until retention expires.

## Out of scope

- **The queue store.** Storing a replicated log on queue nodes is a new storage mechanism. It is gated by
  the ADR-012 §6 storage gate (ADR-021's remaining scope for #58 and #59, not yet accepted) and must not use
  PostgreSQL (ADR-024 / ADR-039) unless it is a new gate ADR. Any new queue store needs its own gate ADR under
  ADR-012 §6 before any code, per `AGENTS.md`. This ADR does not authorize it.
- **The consensus or quorum protocol** beyond the recommendation in §4 (leaderless quorum append). It needs its
  own ADR, which is the replication gate for a multi-operator log.
- **A queue or pub/sub runtime pallet** and any on-chain queue registry. New runtime storage needs its own gate.
- **Fees, pricing and token economics.** Per-message billing is a product choice (Open question 11). It runs
  through ADR-029 escrow and ADR-046 fees, and needs its own decision.
- **Streaming payments** (#51), which is gated by #19 metering and settlement.
- **An SQS- or SNS-compatible API surface.** A translating Portal is allowed by ADR-043 §3, and it is not a
  queue node. Its design is out of scope.
- **Cross-region placement, exactly-once delivery, and global ordering.**
- **Size padding and metadata hiding** (Open question 5).
- **Changing the mailbox service or ADR-045.** The mailbox stays as it is. This ADR only says it must not be reused as
  the queue store.
- **Amending ADR-043 or ADR-012.** Kill-test rows K10 and K11 are proposals only.

## Consequences

- Queues and pub/sub get a documented, testable destination: the kill-test rows K10 and K11, and tests T1–T19.
- The mailbox remains a delivery channel for workload specs. This ADR keeps it apart from the queue, so a
  queue is not built on an in-memory, single-operator service.
- Queue implementation is blocked on a new storage gate. Until that gate is accepted, only the canonical
  encoding and test vectors (Stage Q0) can proceed.
- The Control Plane gains no authority. A queue node carries no Control Plane credential.
- Per-message billing and a queue registry on chain each need their own decisions.

## Decisions (accepted 2026-12-18)

- Q1 (delivery semantics): at-least-once, with idempotent consumers. Reason: exactly-once needs coordination across replicas during partitions.
- Q2 (ordering): FIFO per message group only. Reason: a total order per queue needs a leader, which is a new authority.
- Q3 (retention): 14-day default and 14-day maximum in stage 1. Reason: a longer maximum needs a storage-cost decision and an erasure review first.
- Q4 (dead letters): 5 receives, then the dead-letter queue, with the same retention as the source queue. Reason: the recommended default bounds poison-message retries without a new retention rule.
- Q6 (replication): R=5 and W=3, across at least three independent operators. A queue refuses to start below three and reports the degraded state. Reason: the recommended defaults give survival of two replica losses with explicit degraded reporting.
- Q7 (appends): leaderless quorum, with no queue leader. Reason: a leader is a single point of authority under ADR-043.

## Open questions for the accepting reviewer

5. **Metadata.** Does padding or size bucketing of messages and queue names belong in this ADR?
   *Recommendation:* no for the first stage. State the leakage in the threat model, and revisit with a dedicated ADR
   if tenants need it.
8. **Signature cost.** Is per-message composite ML-DSA-65 acceptable, given its signature size?
   *Recommendation:* sign a batch Merkle root per window with the composite key, and keep per-message Ed25519 for
   the fast path where the producer's key is available. The batched form needs its own test vectors (T17).
9. **Queue node role.** A separate binary, or a mode of the Provider Agent?
   *Recommendation:* a separate binary (§8). It keeps the Agent's workload-execution role unchanged and avoids
   mixing storage duty with workload duty on one process.
10. **On-chain metadata.** Does the queue commitment need a runtime pallet?
    *Recommendation:* not in the first stage. Use provider keys already on chain and bounded locators. A pallet
    needs its own gate under ADR-012 §6.
11. **Pricing.** How is a message billed?
    *Recommendation:* a per-request charge plus a per-GB-month retention charge, settled through ADR-029 escrow, with
    usage reported by queue nodes and checked by validators as ADR-029 §6 describes. The numbers are a product
    decision and are not set here. Streaming (#51) comes later.
12. **Kill-test rows.** Should K10 and K11 be added to ADR-043 §2?
    *Recommendation:* yes. Without them ADR-043 does not cover queues, and a queue could be built on the Control Plane
    without failing any row.
13. **Mailbox reuse.** Should the queue reuse the mailbox command?
    *Recommendation:* no. Reuse only the consumer-signature check (`control-plane/internal/envelopesig`), not the
    in-memory store (`mailbox.go:196-198`) or the chain-observation deletion (`mailbox.go:61-66`).

## Verification

Docs only. This change adds one file, `docs/adr/060-queues-and-pubsub.md`. No build, test or lint was run,
because no code changed (`make fmt`, `make lint` and `make test` are not affected by a Markdown file). The
file references were checked against the worktree at `645b49f` as listed in Context. ADR-055 was not found:
`origin/claude/adr-055-object-and-block-storage` does not exist on the remote (`git ls-remote` returned no
refs), and ADR-055 is not on `main`. This ADR does not depend on its content.

## Amendment 1 (Accepted, 2026-12-21): dead-letter representation

Proposed by the implementer of Stage Q1 (PR #472). Accepted by the repository owner on 2026-12-21, option 1: keep the marker through Stage Q2, and revisit a separate dead-letter queue with the queue registry gate. Refs #351.

§7 says a message that reaches `max_receives` "moves to a dead-letter queue (a normal queue with its own id and
retention)". Implementing that needs a queue with its own id, and creating a queue is what the queue registry does.
§9 Out of scope says a queue registry on chain needs its own gate. So a separate dead-letter queue cannot exist
before that gate, while the store can.

Stage Q1 therefore implements the move as a **dead-letter marker**: a signed lease-log record, per consumer, for one
`(queue_id, producer, sequence)`. The record stays in the store until retention, is never redelivered, and cannot be
acked. The consumer lists its dead letters. This keeps §7's properties that matter (no deletion, no loss, a signed
move, bounded retries) and needs no new queue id.

Options, with the recommendation first:

1. **Keep the marker in Stage Q1 and Q2. Revisit a separate dead-letter queue with the queue registry gate (Stage Q3).**
   Recommended. No re-signing and no new queue id are needed, and the properties above hold.
2. **Separate dead-letter queue, owned by the consumer, now.** The payload would be the original signed entry, carried
   as opaque bytes, so the original producer signature is not re-made. Needs the queue registry gate first.
3. **Drop dead-lettering; leave a skipped message in the store with no marker.** Simplest, but loses the signed record of
   the move, and a consumer cannot tell a skipped message from one that was never delivered.

## Amendment 2 (Proposed, 2026-12-21): where the queue service runs and who verifies

Proposed for the owner's decision. It changes no accepted rule. It refines §3 and §8 for the tenant path, which the
ADR-067 gate now covers. Refs #351.

**Problem.** §8 makes a queue node a separate process with no Control Plane credential. §3 has the node refuse
unsigned requests itself. The gate (ADR-067, `TENANT_RPCS` in PLUG_IN.md) is in the Agent, and PLUG_IN forbids a
second verifier. Nothing says which one is authoritative for a queue request.

**Decision (recommended).**

1. **The Agent is the only tenant-facing listener.** It serves `/openinfra.queue.v1.QueueService/{Append,Receive,Ack,DeadLetters}`
   on its own port, as the storage node does (ADR-068 §2, `agent-storage`). The gate runs first: it refuses an
   unauthenticated request, rate-limits it (C6), and checks the caller against the lease on finalized chain state.
2. **The queue node re-verifies every request.** The Agent forwards the original signed request (headers and gRPC
   frame) to the queue node over loopback, authenticated by the Agent's identity. The node runs the same checks
   again, so §3 holds: an unsigned or stale request is refused by the node. Gate and node both verify, and the gate
   is an early refusal, not the only check.
3. **Append verifies the composite producer signature.** A tenant's long-lived key is composite (§3). The entry's
   `producer_key` stays 32 bytes: it is the short id, `blake2b-256(public key)` (ADR-050 §1). The Append body carries
   the full composite public key, which the node checks against the short id, then verifies the signature over the
   canonical entry bytes with the context `openinfra-queue-entry-v1` (`control-plane/internal/compositesig`).
4. **The node has no Control Plane credential.** It reads finalized chain state with its own RPC configuration, as
   a bounded locator (§5). It needs the chain genesis hash and the provider account to rebuild the signed digest.

**Trade-off.** A forged request must pass both the gate and the node. A compromised Agent can still forward requests
it has accepted, but it cannot make the node accept a request that the node itself cannot verify, and the node
holds only ciphertext (§10).

**Options.**

1. **Recommended: gate then node, both verify (above).** One signature scheme per request, with the node as the
   authority for the queue.
2. **Node only, no gate.** The Agent forwards unchecked. Simpler, but the rate limit (C6) and the chain lease check
   then run only in the node, which duplicates the gate's work.
3. **Gate only, node trusts the Agent.** Rejected: it drops §3's requirement that the node refuse unsigned requests.

**Tests required before any endpoint is exposed.**

- E1: an Agent-forwarded request with a forged Ed25519 signature is refused by the node.
- E2: an Append whose composite producer signature is missing a component is refused by the node (ADR-060 T5).
- E3: an Append whose full public key does not hash to `producer_key` is refused.
- E4: a Receive from a caller who is not the lease consumer is refused by the node, even when the gate passed.
- E5: a request signed for one method cannot be replayed as another (C7).
- E6: the node refuses to start with its loopback listener disabled by configuration (default off).

## Known gaps (recorded 2026-12-21)

- **Power-loss durability is untested.** The store's fsync-before-ack is tested only against a SIGKILL of a process
  (ADR-071 S1). A power loss or kernel crash needs a VM with a device-mapper fault target (dm-flakey) or a crash
  harness. Neither ran in the build environment, so no test claims power-loss safety.
- **Separate dead-letter queue** waits for the queue registry gate (ADR-073). Until it is accepted, dead letters are
  the per-consumer marker of amendment 1.
- **Endpoint** placement is decided in Amendment 2 (the Agent gate, then the loopback queue node). Nothing is exposed
  to tenants until #476 conditions C5 to C7 are wired in the Agent. No Control Plane queue handler exists.
- **Replication** of the Q1 store across real nodes is wired (ADR-070 quorum over StoreNode) but off by default, and
  no endpoint carries it yet.

**Who listens.** Items 1 to 4 describe the tenant path through the Agent. The replica set is different: a
replica is dialed by the tenant client and by its peers at its own address, so when a node serves public addresses
(`--listen-public`, ADR-084 Amendment 3) it terminates TLS itself. `TENANT_RPCS` does not protect those calls. The
node's own checks do (the replica certificate, the caller signature, the rate limits), and they must be complete
before a public port is opened. Until that decision, a replica listens on loopback only.

## Amendment 3: sealing, payload_hash, and what a consumer needs to open (Accepted 2026-12-21, decided by the coordinator under Florian's delegation)

**What exists.** `tenantctl queue send` seals the plaintext itself (`internal/queuepayload`): X-Wing HPKE to the consumer's hybrid key, with its own context labels.

- `payload_hash = sha256("openinfra-queue-payload-v1\0" || salt || plaintext)`, with a fresh 32-byte salt per message.
- The salt travels inside the sealed body, never in the entry. A plain hash of a low-entropy message could be guessed by anyone who sees the entry, so the salt is what stops that.
- The HPKE info is `"openinfra-queue-seal-v1\0" || u32le(len(queue_id)) || queue_id || message_id`, where `message_id` is the ADR-060 §Entry id, which depends on `payload_hash`.

**The gap this amendment closes.** The consumer could not open a body. The HPKE info needs `message_id`, which needs `payload_hash`, and the signature check needs the rest of the signed core. `ReceiveResponse` carried only `sequence`, `ciphertext` and `signature`.

**Accepted.** `ReceiveResponse` gains these fields. They are additive: old readers ignore them, and the signed entry is unchanged.

| Field | Type | Why the consumer needs it |
|---|---|---|
| `payload_hash = 4` | bytes, 32 | HPKE info and the salted commitment |
| `prev_entry_hash = 5` | bytes, 32 | rebuilds the signed core |
| `group = 6` | bytes | rebuilds the signed core |
| `ciphertext_hash = 7` | bytes, 32 | rebuilds the signed core, and checks the body |
| `deadline = 8` | uint64 | rebuilds the signed core |

**Consumer checks, in order.** The node is trusted for none of these, but this amendment does not make the consumer stateful. The consumer pins the producer's composite public key. It then: (1) checks that the pinned key's short id is the producer it asked for; (2) checks that the body hashes to `ciphertext_hash`; (3) rebuilds the entry core from the requested queue and producer and the returned fields, and verifies the producer's composite signature with the pinned key; (4) opens the body and checks the salted `payload_hash`. Only then does it print the plaintext (base64, so binary payloads print distinctly). It never acknowledges on an error. `tenantctl queue receive` implements this with `--consumer-private-file` and `--producer-pub-file`, and the tests alter each field as a lying node would.

**What a lying node can still do (remains after this amendment).** The consumer keeps no record between receives, so a node can replay an old, validly signed entry of the same queue and producer, reorder entries, or withhold them. Signatures and hashes don't prevent that. A per-queue record of the last accepted sequence and entry hash is the next step. On `claude/queue-create` the consumer keeps that record (`queue_consumer.go`): an opened entry must continue the last acknowledged one, so replay, a skipped sequence and a fork are refused, and ack needs an opened sequence. The record is local to the consumer; it detects these cases and does not prevent them. Nothing in this amendment can be proven against a lying node: the consumer and the producer can only check what the node returns, never that the node stored, kept or delivered a given entry. A node that holds a fork at a sequence can be detected by a producer's resend, not prevented. The sender's recovery from a lost reply (a pending entry that is kept, never dropped, and probed before any new entry is signed) is in the recovery PR; in this PR a stuck pending entry stays stuck, and `--abandon-pending` is removed. The entry's `deadline` is signed but not checked or shown to the consumer yet. The signed core binds the queue id only, so queue ids must be unique across the chain until the registry (ADR-073, policy amendment) binds the owner.

**Not decided here.** Where a consumer publishes its hybrid public key, and where a producer's key is published for pinning. Until the registry (ADR-073) exists, both are files.

## Amendment 4: held-entry query and recovery of a pending send (Proposed, 2026-12-21)

Status: **Proposed**. Nothing merges on it, and no code for it is written yet, until the coordinator accepts it and the security review has read it. The security review of 5a1259a found four gaps (QR1 to QR4 below) and a low item. QR1 to QR3 are built on the branch that carries this text; QR4 is text only; abandon stays off until the consumer read in "Consumer quorum read" is built and reviewed.

**Problem.** A producer's send can end with a lost reply, so the entry may or may not be on the node. The sender keeps the entry pending. Today a pending entry can be resent but never dropped, so a stuck entry stays stuck. The node's gate (expiry, lease, signature) runs before its duplicate check, so a refusal does not show whether the node holds the entry. A refusal therefore cannot prove absence, and no error code can be used to abandon an entry.

**Query.** A new read-only RPC, `HeldEntry`, answers what the node holds at one sequence of one producer's chain:

- Request fields: `queue_id`, `producer_key` (short id), `sequence`, the node's `genesis` and `provider` (bound to the node), `valid_until` (at most 300 seconds ahead), and the producer's composite signature over all of them under the context `openinfra-queue-query-v1`.
- The node checks the signature against the producer key the request names, checks the binding to its genesis and provider, and checks `valid_until` against its own clock. It does not check the queue lease or the entry's expiry. Both are needed so that the query works after the entry has expired.
- Answer: either `nothing` at that sequence, or `held` with the stored entry's digest (the entry hash of ADR-060 Amendment 3, the core hash). It never returns the payload, the ciphertext, or the signature.
- Only the producer's key can ask, so no one else can probe a queue. The node rate-limits queries per producer key and per source, like its other calls.

**Recovery, on the client.** For a pending entry at sequence S, the client asks every replica in the policy's replica set (ADR-073 Amendment 1, the replica list the owner set up):

1. If any replica holds S with the same digest as the pending entry, the entry was sent. The client clears the pending state and moves on.
2. If a replica holds S with a different digest, the client stops and reports a fork. It does not sign anything new at S.
3. If every replica answers `nothing`, and the pending entry's signed `deadline` is at or below the finalized height that each replica reports in its answer, the entry can no longer be accepted by any node. **Abandon is switched off** (QR2): the client does not drop S, in code or in this text, and reports that the entry stays pending. An abandon is allowed only after the consumer quorum read below is built, because one replica that kept the entry and answers `nothing` would otherwise let a consumer accept the abandoned message as genuine.
4. If any replica does not answer, the client keeps refusing and names the replica that did not answer.

**Under quorum.** The entry may be held by some replicas and not others, below the write quorum W. The client then branches on the deadline, read from the finalized height each replica reports:

- **Deadline not passed.** The client resends the same signed entry bytes to each replica that answered `nothing`. The bytes, the digest and the message id are the same, so a replica that already holds the entry answers `already_stored`, and the send is idempotent. Once W replicas hold the digest, the entry is durably sent and the client clears the pending state. Until then the client keeps the entry pending and reports the count, as "held by N of M".
- **Deadline passed.** The entry is on fewer than W replicas and no node can accept it any more. The client does not abandon it and does not report it as durably sent. It reports "held by N of M" and refuses.

**Why there is no copy route past the deadline.** A replica that holds the entry could copy it to the others. The copy would need a proof that it was stored before the deadline. The only proof available is one replica's signed statement of the height at which it stored the entry, and a single lying replica can make that statement. Other replicas would then accept an entry past its deadline on one node's word. So this amendment does not allow a copy past the deadline. The cost is that an entry held by fewer than W replicas after its deadline stays under quorum, and its durability is the operator's problem until a separate design exists.

**Exception for a freeze's carry-over (ADR-084 Amendment 4, step 2).** The rule above is lifted for one case only: a replica
frozen for replacing a lost replica (ADR-084 Amendment 4) may copy an entry past its deadline to the survivors, so that the
history is kept. The copy is marked as copied past its deadline, and it is delivered with the note that it expired. The copy
confirms nothing: no node accepts a new append for it, and a confirmation under the old version is not counted after the freeze
(ADR-084 Amendment 4, "Rules added before acceptance"). The owner abandons nothing silently; an entry left under quorum after
its deadline is reported as before. Outside a freeze, the rule above stands unchanged.

**Way out for a stuck producer.** The owner publishes a new policy version with a fresh producer key, through the setup bundle (ADR-073 Amendment 1) and an on-chain commitment update. The new key starts a new chain at sequence 1, with the zero predecessor hash, so the stuck chain never blocks the queue. The old chain stays readable up to its last entry held by a quorum of replicas, and a consumer reads it up to that point. The old producer key is not listed in the new policy, so the node refuses its appends after the admission renews. Nothing is copied and no deadline is extended.

**What a consumer does with an under-quorum entry.** An entry held by fewer than W replicas may appear at some replicas and not others. The consumer treats it as not delivered: it does not open it, does not acknowledge it, and does not advance its record past the last entry that a quorum holds. A consumer that opened it before learning it was under quorum has already recorded a delivery; it must not ack that sequence, and it reports the sequence so the owner can see it. Receiving from one replica is not enough to call an entry delivered.

**Replica list and quorum (QR1).** The client takes the replica list and the write quorum W from the owner's setup bundle, after the finalized chain has confirmed the bundle's commitment (ADR-073 Amendment 1). The bundle carries the list itself; `Verify` checks that the list recomputes the signed replica-set commitment. No flag sets the list or W. The `--replica` flags supply only addresses, one per policy replica. The client refuses a list with a duplicate, a policy replica without an address, an address for a provider outside the policy, or a W outside 1 to M. The decision requires exactly M distinct answers and 1 <= W <= M, and refuses otherwise, so one replica named twice can never count as a quorum.

**Finalized height and the lock (QR3).** A node keeps the highest finalized height it has seen in a file under its replay directory, written before the value is used, and reloads it on start. A lower chain read, from a lagging or lying replica, does not lower it. The Append deadline gate and the held-entry answer both use this floor. A malformed floor file stops the node. The Append check, its write, and the held-entry query's height read with its lookup each run under one node lock, so a query never reads a height newer than the entries it looks at.

**Consumer quorum read (next slice, required before any abandon).** A consumer that receives or acks an entry first reads the same digest from W replicas. Until W replicas agree, the consumer treats the entry as under quorum and does not open or ack it (see "What a consumer does with an under-quorum entry"). Only after this read exists can the producer's abandon of step 3 be allowed. Until then the consumer reads one node, as it does today, and abandon stays off.

**Caller limits and the route through an Agent (QR4).** The held-entry query is not reachable through any Agent yet, and no code routes it there. When it is routed, the forwarder applies the pre-authentication bounds first: a maximum request size, and a rate limit per source address, applied before any signature check. The route needs no queue lease at the forwarder. The node's per-producer and per-node limits sit after the signature check, so they do not bound unauthenticated callers, and they are not the source limit this text relies on. This route is not reachable until the forwarder bounds are built and the security review has read them.

**Producer rule that follows.** The client should refuse to send an entry whose deadline is closer than the time it needs to reach quorum. This is not built yet, and the margin rule is open. The margin will be set by the client's configured retry window, and it will be stated in the client's error text. This keeps the under-quorum case from happening in the normal path.

**Query lifetime (low).** The client's default lifetime for each signed query is 120 seconds, not the node's 300-second maximum, so that clock difference of a few seconds cannot refuse every query.

**Node rule this needs.** A node refuses `Append` for an entry whose `deadline` is at or below its own finalized height. The rule is new, and it is what makes step 3 safe: after the deadline, no node can accept the entry, so "nothing" at every replica is final for that entry. The rule reads the height through the floor of QR3. Step 3 stays off until the consumer quorum read is built too.

**What this does not prove.** Nothing can be proven against a lying node. A node that holds an entry and answers `nothing`, or answers a fork, is not detected by this query alone. The client can only refuse when replicas disagree, when a replica is silent, or when a deadline has not yet passed. Quorum across the replica set is the only protection against one node lying, and the policy's write quorum is what it relies on.

**Limits.** The query is rate-bounded, it returns a digest and not the entry, and its signature covers the node, queue, producer, sequence and validity. These limits are what the security review must read before the PR.

**Built on `claude/queue-create` (not merged; the RPC waits for the security read).** The security findings are in the "Replica list and quorum", "Finalized height and the lock", and "Caller limits" paragraphs above. Tests: one per finding, each failing without its fix (decision refusals, `TestRecoverTakesTheReplicaListFromThePolicyOnly`, `TestRecoverRefusesToAbandon`, `TestFinalizedHeightNeverGoesDown`, `TestHeightFloorSurvivesARestart`, `TestDefaultRecoverTTLLeavesClockSkew`). QR4 has no code and no test, because it is text only. `HeldEntry` in `protocol/proto/openinfra/queue/v1/queue.proto`; the node handler, the per-producer and per-node rate bounds and the binding checks in `internal/queuenode/held.go`; the shared query preimage in `internal/queuequery`; the decision in `internal/queuerecovery`; the client `tenantctl queue recover` in `cmd/tenantctl/queue_recover.go`, tested against three loopback nodes for each outcome. The node rule that refuses Append past the deadline is in `internal/queuenode/node.go`.

## Amendment 5: consumer quorum read (Accepted 2026-12-22, decided by the coordinator under Florian's delegation)

Status: **Proposed**. Built on `claude/queue-create` after the text is in, in its own commit, so Amendment 4's head stays as it is.

**Rule.** A consumer reads the next message from the policy's replicas: M replicas, write quorum W, both taken from the owner's setup bundle as Amendment 4 takes them. It reads each answer as a (sequence, entry hash) pair, and the expected sequence is its last acknowledged sequence plus one.

- **Deliver.** At least W replicas agree on the expected sequence and the same entry hash. The consumer opens the entry from one agreeing replica, checks its signature and its chain, and records the delivery. A replica that disagrees cannot change the result.
- **Not delivered, not lost.** Fewer than W replicas agree. The consumer records nothing and acks nothing, reports "held by N of M; not delivered", and exits non-zero. The entry stays on the replicas, and a later read may deliver it.
- **Fork.** Two different hashes each reach W at the expected sequence. The consumer refuses and changes nothing.
- **Order.** A quorum on a sequence other than the expected one is refused, as a replay or a skip. The consumer never moves past an unacknowledged entry.
- **Slow or silent replicas** count as no answer for that read. One replica that answers a different hash cannot deliver anything on its own, and the report names it.

**Ack.** `queue ack --bundle` sends the ack to every replica and counts a write quorum (see "Acknowledgement across replicas"). The plain single-node ack refuses once a consumer has read the queue through its policy, and names `--bundle`. Every ack carries the entry hash the consumer delivered, and the node checks it against the stored entry at that sequence (QA3b). No receive is made in the ack path and no lease is needed: a matching hash is the proof. A request with no hash comes from an older client and is refused with a message that says so. A refused replica is retried on the next run, and nothing is recorded for it.

**What this does not prove.** W agreeing replicas are the protection. A read that finds fewer than W does not prove that the message does not exist. A lying majority can still deliver a false entry, as Amendment 3 already states.

**Acknowledgement across replicas (Proposed, 2026-12-22).**

- **Send.** After it opens and records a delivery, the consumer sends the acknowledgement of that sequence to every replica of the policy, each with its own signed request. A replica accepts the ack only when the request verifies under the consumer's key and the entry hash matches the entry the replica stores at that sequence.
- **Done at a quorum.** The sequence counts as acknowledged once W replicas have accepted it. The consumer then advances its record. The record is the reference: a replica's state does not move it.
- **Late replicas.** A replica that did not confirm is written into the consumer record as owed. The next run of the consumer retries each owed ack before it reads anything new. A late replica that comes back still holding the entry does not deliver it again: it returns it only to a consumer whose lease on it is not acked, and the consumer's record already says that sequence is acknowledged. Delivery stays at least once, and the record is the place where it is decided.
- **Space.** A replica frees the storage of a segment only when retention has passed and every entry in it is acked by every consumer on the policy's list, on a signed ack that it verified. A replica with no consumer list frees nothing. Retention alone no longer frees unacked data. A segment may also be freed when three providers whose first retained sequence is above it say that its entries are gone there (ADR-084 Amendment 5, rule 4). The entries then count as settled for that free only. A consumer added to the queue later does not receive the freed entries: the owner may add it, with a notice (ADR-084 Amendment 5).

**What the owner sees when an entry stays below quorum.** The consumer reports "held by N of M at sequence S; not delivered", names the replicas that disagree, and exits non-zero. Nothing after S on that producer's chain is delivered, because the consumer never moves past an unacknowledged entry. Other producer chains of the same queue are not affected. The blocked chain stays blocked and visible: the owner sees the sequence and the count in the consumer's report, and does not see it cleared by time.

**Exits.** Two, and no others. (1) Before the deadline, the producer resends the same signed bytes, through `queue recover` (Amendment 4): once W replicas hold them, the sequence is sent and the chain moves. (2) After the deadline, the owner publishes a new policy version with a fresh producer key (Amendment 4, "Way out for a stuck producer"). The new key starts a new chain, which the consumer reads with its own record. The old chain stays blocked at S: the protocol has no skip, since a skip would be a gap the consumer cannot tell from a withheld entry. Retiring the old chain is a decision for the owner and is not built here.

**Dead-lettering in a policy queue.** A read takes no lease and counts no receive (zero visibility is a peek). The consumer's own record counts the handovers of its opened entry: the first handover sets the count to 1, and each later handover of the same unacknowledged entry adds 1. The count is saved before the entry is printed, so a crash between the count and the print still counts. A read never acknowledges an opened entry. After a crash, the next run hands the same entry over again from the record, once a replica returns that entry hash. At the policy's `max_receives` (default 5 when the policy leaves it at zero), the next run dead-letters the entry instead of handing it over: the consumer sends a dead-letter ack bound to the entry hash, and the record moves past the sequence once a write quorum accepted it. The entry is never presented as processed. The node checks the stored entry hash, refuses a forged hash, and refuses a dead-letter for a sequence this consumer already acknowledged; a repeated dead-letter is idempotent. No lease is needed (QA3b), so a replica that answered only the peek read can still take the dead-letter. A dead-lettered entry stays in the store until retention ends. Ordinary reads never return it. `DeadLetterRead` returns the caller's own dead letters with their bodies, read-only, under the same checks as `DeadLetters` (the caller is the policy's consumer and holds the lease). It pages: a page holds about 2 MiB of bodies and always at least one entry, and `more` with `next_after` says where to continue, so a page stays under the 4 MiB gRPC limit. `tenantctl queue dead-letters` reads every page with the consumer's keys, and it refuses an empty page that says more follow, and a cursor that does not advance, so a faulty node cannot make it loop. The space rule counts a dead-letter like an ack. A late replica is not dead-lettered by its misses.

**A consumer that never acks.** Retention alone no longer frees unacked data, and a queue is capped (`MaxQueueBytes`). One consumer on the policy's list that never acks therefore holds the space of every entry it has not acked, and the producers on that queue are refused (`ResourceExhausted`) once the cap is reached. This is intended: the owner sees the refusal, and it ends when that consumer acks or the policy changes.

**Acks without a read.** An ack or a dead-letter with the right entry hash needs no message lease. It only marks the consumer's own share of that entry as done. A segment is freed only once every consumer on the policy's list has acked or dead-lettered every entry in it (see "Space" above), so one consumer's early ack cannot free an entry for the others.

**Limits, stated.** An ack or a dead-letter needs no lease, only the entry hash. The hash is the only proof that the caller means this entry, so an ack from a consumer that never read the entry is accepted if it has the hash; it frees only that consumer's own space, and it harms no other consumer. The dead-letter ack has no separate signature: it is authenticated like every ack, by the consumer's caller credentials at the Agent route. The node cannot count deliveries, so a consumer that dead-letters before `max_receives` is not detected; only its own record enforces the limit, and it harms only itself, since its own messages are skipped while every other consumer still receives them. **Not built yet.** Owner access to dead letters: `DeadLetterRead` serves the consumer only, and the owner has no read path to another consumer's dead letters; owner read is a follow-up that needs its own design for how the owner authenticates to the node. The lease check in the handler for `DeadLetterRead` (and for `DeadLetters` and `Ack`) repeats the gate's check, so it is defence in depth: a test cannot reach it through the wire. There is no queue status command. The sweep runs on a timer in the node (`--sweep-every`, one minute by default) and frees nothing without a consumer list; a running node is not yet tested on a real chain.

## Amendment 6: a separate dead-letter queue through the registry (Accepted 2026-12-23, technical part; decided by the coordinator under Florian's delegation)

Proposed after the queue registry landed on `main` (ADR-073, runtime 38, owner-keyed records per its Amendment 2). Amendment 1
deferred a separate dead-letter queue to this gate. Refs #351. Rewritten after the security review of #870 (QG1 to QG13): the first
text could not be built on the store and node as they are, so it is replaced by the way below.

### What it changes

When a message reaches `max_receives`, the consumer that received it can forward it to a **dead-letter queue owned by that
consumer**, a normal registered queue with its own id and retention. The forward is an ordinary `Append` by the consumer. The
original signed entry is carried inside it, byte for byte, so the original producer's signature is kept and checked again by the
reader. The node never trusts the forwarder about what the original said.

### Who forwards, and the entry

- Only the consumer that owns the dead-letter queue forwards, and only its own dead letters. The source queue's owner does not
  co-sign: the entry was already delivered to this consumer, so forwarding gives no new right. Another consumer of the source
  cannot fill this consumer's queue.
- The dead-letter queue has one producer and one consumer, both the consumer account. The owner is the same account (ADR-073
  Amendment 2). Writer and reader are one party, so a forged forward only fools its own author.
- The outer entry is an ordinary entry in the consumer's own chain: its sequence, the previous entry hash, and a fresh deadline are the
  consumer's. Its sealed body is the original entry unchanged: the core, the producer's signature, the producer's composite public
  key, the ciphertext, the source owner, the source queue id, and the source policy version. The reader verifies the original
  signature with the producer key it pinned from the source's commitment. No node check depends on the source's current policy, so
  an owner who replaced a producer key (Amendment 4) does not strand old dead letters.
- No new append path and no exemption in the node: the store takes the outer entry like any other, with its own sequence and
  deadline. The original's sequence and deadline stay inside the sealed body.
- **The signing key.** The consumer needs a composite signing key, which it does not have today (its key is the KEM key of
  `consumer-key`). It is generated at setup with the composite scheme (ADR-050), and it is stored like a producer key (mode 0600, the
  ML-DSA seed beside it). Its public key is the producer key of the dead-letter queue's policy. This is a new `tenantctl` step and no
  on-chain fact. The composite key's Ed25519 half is the consumer's account, so this applies to Ed25519 accounts only.

### Id, size, retention

- Id: the id of ADR-073 Amendment 3, with owner = the consumer and nonce = `blake2b-256("openinfra/queue-dead/v1" || source_owner ||
  len(source_queue_id) || source_queue_id)`, 32 bytes. That is, `queue_id = blake2b-256("openinfra/queue-raw-id/v1" || consumer ||
  nonce)`. The nonce is derived, not random, so the consumer finds the same id again after losing its record (QG14). Two consumers of
  one source get two ids, because the consumer is the owner in the outer hash (QG10). The node accepts this id as it accepts any id
  of Amendment 3.
- Size: an entry holds up to 256 KiB of signature and ciphertext, and the outer entry adds the composite key, its signature and the
  seal. A dead letter near the limit therefore cannot be forwarded. The limit for a forwarded entry is lowered so the outer entry
  fits, or the entry stays a marker only (QG6). The exact number is set in the first code PR, with a test at the limit.
- Retention: at most 14 days, the maximum of Q3 (QG5). The default is the source's retention (Q4), which is 14 days at most as well.
  A message forwarded late in the source's retention lives up to the dead-letter queue's full retention after that: a forward on day 13
  of a 14-day source copy lives up to 14 more days (QG12). The node cannot refuse a late forward, because it does not see the source;
  only the client can. A consumer that wants the copy gone early must delete it itself, which nothing does today.
  Erasure follows §10: the ciphertext is deleted when the dead-letter queue's retention ends.

### Marker, forward, and the state in between

- The source marker stays as it is: final, counted like an ack for freeing space, never removed (QG13). A segment is freed only after the
  source's retention, so the entry stays on the source until then in any case. Nothing new holds the source's space.
- The forwarding state (pending, done at W replicas) lives in the consumer's own record, not on the source node.
- **Saved before the first send.** The consumer saves the outer entry before its first send, as for a pending send (Amendment 4).
- **A retry resends the same bytes.** A retry after a timeout sends the saved outer entry again, and the dead-letter queue answers
  `already_stored`. Sealing again would give another hash and a fork refusal (QG11). After a lost local record a double is possible,
  and the reader drops it by the inner entry hash.

### Open for review (not decided here)

- **The deposit (Florian's decision).** `register` is free on the testnet (ADR-073). Whether a registration needs a deposit stays open
  for Florian. This amendment does not build it.
- **The 64-queue quota (Florian's decision).** A queue owner has 64 queues, and `retire` gives no place back (ADR-073). A consumer of many
  sources runs out of dead-letter queues. Whether a dead-letter queue is shared per consumer, or freed after use, stays open.
- **Real network.** The code waits for both decisions before any real network. Off by default.
- **Which node holds the dead-letter queue.** It needs the placement of the source queue (Amendment 2), with W of its own replicas,
  and no Control Plane authority.

### Tests required before code

- A forward whose sealed original has a wrong producer signature or a wrong entry hash is refused by the reader.
- The reader refuses an inner entry whose source owner or source queue id differs from the consumer's pinned source policy.
- A forward whose outer entry is not the consumer's next sequence in its own chain is refused by the node.
- A retry after a timeout resends the saved bytes and gets `already_stored`; a re-sealed copy is refused as a fork.
- Two consumers of one source get different dead-letter queue ids.
- The dead-letter queue refuses an append or a read by anyone but its consumer.
- A dead letter at the size limit either forwards or is refused with its reason, and the test covers the limit.
- Break each check on purpose and see the test fail (the same rule as QA3b).

## Amendment 7: the consumer settles a dead letter explicitly (Accepted 2026-12-23, technical part; decided by the coordinator under Florian's delegation)

Found by the native run of suite 83 on runtime 38. After a dead letter, the node skips the sequence on receive, but the
consumer's record kept it as opened, and the client refused every later receive with "opened and not acknowledged". A plain
ack of a dead letter is refused by the node, so the consumer had no call to move past it.

The earlier text, which this amendment completes: §7 says a dead-lettered message is "not a deletion" (Dead letters). Amendment 1
says the marker "is never redelivered, and cannot be acked" (Option 1, the marker of Stage Q1). Amendment 5 defines the
dead-letter settle, `Ack` with `dead_letter` and the entry hash, which the node already serves (`DeadLetterAck`). Nothing in the
text says how the client uses it, and the client had no call. This amendment writes that rule.

1. **Receive never skips a dead letter silently.** A skipped message would be lost without anyone being told. The consumer settles
   each dead letter explicitly, with `Ack` and `dead_letter = true` and the entry hash it delivered (`tenantctl queue ack
   --dead-letter`). The node keeps the marker for that consumer only.
2. **The normal path forwards it.** With a dead-letter queue configured, the consumer's client forwards the dead letter (ADR-060
   Amendment 6, `internal/queuedead`) and settles it only once the forward is confirmed. The consumer then takes the next one.
3. **Without a dead-letter queue**, the client settles with the one explicit call above. The message is then not redelivered and
   not in the consumer's view, but it stays in the store until retention, as the marker does (Amendment 1).
4. **A refused receive names the settle.** The refusal says which sequence to settle, and that the settle is `queue ack` or
   `queue ack --dead-letter`, so a consumer is never stuck without knowing why.
5. **A settle is per consumer.** Another consumer of the same queue keeps its own view of the sequence. The store test
   `TestDeadLetterSettleDoesNotAffectAnotherConsumer` checks it.
6. **A plain ack of a dead letter stays refused.** Only the explicit dead-letter settle moves a consumer past one.

Unchanged: the node accepts a dead-letter only with the hash of the entry it stores (Amendment 5, QA3b); a repeated settle is
idempotent; a sequence the consumer acknowledged cannot be dead-lettered (Amendment 5).

## Amendment 8: the owner states the size, and a replica admits a queue only with room (Accepted, 2026-12-25)

Accepted 2026-12-25: the principle (the customer sets a required maximum size, and a provider refuses a queue it cannot hold) is the repository owner's, given in the project chat. The details below marked as coordinator decisions are the coordinator's technical settlements of that principle, and the owner may change them.

The owner's signed policy states `max_bytes`, the most the queue may hold on each replica. It is part of the canonical policy,
so the commitment on chain covers it, and it needs no runtime change. `max_bytes` counts each entry as stored, with its signatures: about 3.6 KB for an entry of a few bytes of payload, so a queue of small messages fills much faster than its message count suggests. A queue states at least two entries more than the producers its policy lists, each of the largest size as stored, so that each producer's newest segment fits with room for two entries. A segment is a quarter of the size per producer. A bundle that states no size is refused. There is no
default size: the 1 GiB of the store's own default never applies on a node. The bundle format changes with this field, so an
older bundle, which states no size, is refused at admission with a clear message; no compatibility code is kept.

Each node has two settings of its own: the most it accepts for one queue, and the most for all queues together, counting what it
has promised. It admits a queue only if both hold once it is added, and it says no at admission, before the first entry is
stored (`ResourceExhausted`, naming the limit). A lower size from a later bundle stops new entries only; it never deletes
unacknowledged entries. A raised size needs room in the node's total. At start-up, a node that does not have room for one queue refuses that queue by name and does not serve it; it serves the
others. A queue it already holds and is lowered below its entries stays open for reads and acknowledgements, and new entries
to it are refused.

Coordinator decisions (2026-12-25, technical consequences of the principle above; the owner may change them):
- Only the queue's owner can change its size, and only through a newer signed policy. An older policy can never bring back an earlier size.
- A sender that reaches a replica which is full gets a clear "queue full" answer, which is distinct from a node that is down.
- The customer's tooling shows roughly how many small messages a size holds, from the size counted as stored.

A replica that is full does not vote in a send: a send needs its write quorum W of durable confirmations, and it never counts
fewer copies than W. A repair on a full replica neither deletes what it holds nor loops: the refused append waits for the
repair backoff, and the stored entries stay. Space comes back as entries are acknowledged and retention removes them.

## Amendment 9: a consumer may give up one message that its key does not open (Accepted 2026-12-26 by the owner (Florian), through the coordinator, 2026-12-26)

A message sealed to another reader's key stopped this consumer's chain at that message until a new producer key was published.
This amendment adds a third exit to the two of Amendment 5, and one exception to Amendment 3's "never acknowledges on an error".

The consumer may settle its next entry as a dead letter without opening it, only when all of this holds:

1. A write quorum of the policy's replicas agrees on the sequence and the entry hash. A disagreement is never skipped.
2. The entry is the consumer's next one and continues its acknowledged chain, so nothing is jumped over.
3. At least one agreeing replica returns the entry's real body with a producer's signature that verifies under the pinned key, and
   that body does not open with the consumer's key. Answers that fail those checks prove nothing about the message: no skip.
4. The person runs an explicit command that names the sequence and the entry hash. No program skips by itself.

The skip is a dead-letter settle (Amendment 5): it needs a write quorum, it concerns this consumer only, the entry stays in the store
until retention ends, and the record keeps its hash so the next entry still continues the chain. It is not a gap: a quorum holds the
entry, and the consumer has checked that the producer signed it. It cannot be undone, so the command's text says first to check the
key file: the tool cannot tell a message for another reader from a key file that is the wrong one.

## Amendment 10: E4 restated, a queue is used under its owner's lease (Accepted 2026-12-26 by the owner, Florian, through the coordinator)

Status: **Accepted** 2026-12-26 by the owner (Florian), through the coordinator. It goes with ADR-067 Amendment 3, which holds the rule and what it weakens, and restates the test E4 of Amendment 2.

E4 now reads: the node accepts a Receive, an Ack, a DeadLetters or a DeadLetterRead only from a caller on the queue's consumer list, under a lease that is live on this provider and belongs to the queue's owner. It accepts an Append only under such a lease. It refuses a caller not on the list before the replay record is written.

Before this amendment E4 refused a Receive from a caller who is not the lease's consumer, so a listed reader with no lease was refused. The commitment, the lists and the replica set do not change.
