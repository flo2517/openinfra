# ADR-084: Storage gate for the replicated queue log (Stage Q2)

## Status

Accepted (2026-12-23, technical; decided by the coordinator under Florian's delegation). Acceptance authorizes the storage
gate only, not the code: Stage Q2 ships off by default. Refs #351. Needed before Stage Q2 (ADR-070) can store an append on
more than one node. Numbered 084: 083 is taken by #933.

## Context

ADR-070 accepted the single-writer quorum protocol (R=5, W=3) and its append, repair and read rules. It says the queue
store still needs its own storage gate: ADR-068 defines blob storage (immutable, `blob_id`, repair by copy), not appends,
ordering or a log that grows. ADR-071 accepted a local append-only log for Stage Q1 only (one node, one replica, labelled
non-durable). ADR-060 says a new storage mechanism must not use PostgreSQL unless it is a new gate ADR, and ADR-043 takes
PostgreSQL out of the authority role.

Today a message lives on one queue node. A quorum read of it is refused with "held by 1 of 3", and a quorum append does not
exist.

## Decision (proposed)

Each replica stores its entries in the ADR-071 local log, one chain per `(queue_id, producer_key)`, with these additions
that Q2 needs and Q1 did not:

1. **Durable before acknowledgement.** A replica acknowledges an append only after the entry is written and synced to disk
   (fsync of the segment file, and of its directory when a segment is created). An ack before sync is a bug.
2. **Crash recovery.** On start, a replica reads its segments, checks each entry against `VerifyProducerChain`, and drops a
   torn tail (a partial last record) rather than serving it. A replica then holds a verified prefix of each chain.
3. **Fork record.** A fork (same sequence, different content) is written to the segment as a signed rejection record,
   durable like an entry, so the proof survives a restart (ADR-070 §2).
4. **Quota and retention** come from ADR-068 (transport and quota) and ADR-060 Q3/Q4, unchanged.
5. **Repair** copies verified entries from another replica (ADR-070 §3). Repair writes go through the same durable path.
6. **A confirmed append is durable on W replicas.** The producer is told an append succeeded only after W=3 replicas (ADR-070,
   R=5, W=3) have it durably on disk. An acknowledgement held in memory, or sent before the fsync of rule 1, does not count
   toward W.
7. **A replica that lost its disk does not vote until it has caught up.** A replica whose disk was lost, or whose segments fail
   to verify past the tip it had made durable, starts with a shorter chain. It is not counted toward W, and its acknowledgements
   are not counted, until repair has brought it to the tip the quorum confirmed. Without this, an entry confirmed by W replicas
   could be lost when the replicas that still hold it are fewer than W after the rebuilt one votes.

## Options

1. **Segment files on the queue node (recommended).** Reuses the accepted Q1 store, so the code and its tests exist.
   Adds the durability rules above, each with a test.
2. **An embedded key-value store.** Rejected: a new dependency and a second on-disk format, with no benefit over an
   append-only log for a chain that only grows.
3. **PostgreSQL.** Rejected: ADR-043 removes it from the authority role, and ADR-060 requires a new gate ADR for it.

## Tests required before Q2 code is merged (S1 to S7)

- S1: an acknowledged append survives a kill -9 immediately after the ack (fsync before ack).
- S2: a torn tail written during a crash is dropped on restart, and the chain before it still verifies.
- S3: a fork is recorded as a signed rejection and survives a restart.
- S4: a repaired entry is verified before it is written; a wrong entry is refused and nothing is written.
- S5: the store ships off by default, behind the same flag as Q1.
- S6: the producer is not told an append succeeded while fewer than W replicas have fsynced it: a replica that has written but
  not synced does not count, and the append returns `degraded-quorum`.
- S7: a replica that lost its disk is not counted toward W until repair brings it to the confirmed tip. With R - W replicas
  killed after a confirmed append, the confirmed entry is still readable from the survivors (ADR-070 R3).

## Consequences

- Stage Q2 (ADR-070 R1 to R4) can start on this store once this gate is accepted.
- The quorum protocol needs three independent operators (ADR-060 Q6). The testnet has one, so a queue refuses to start with
  fewer. That floor is a real-network decision and stays Florian's (it is not part of this gate).

## Open for review

- Whether a replica's segment directory needs its own quota, separate from ADR-068's. Proposed: no, reuse ADR-068.

## Amendment 1: replica certificate and signed confirmation (technical)

Status: Accepted 2026-12-23, decided by the coordinator under Florian's delegation. Technical: it adds no money, no change of who may use a queue, and no new trust in a machine Florian has not already trusted.

A replica's confirmation (ADR-084 rules 6 and 7) is a signature by the replica's own key, so a producer needs to know that key belongs to a provider the chain knows. The provider's identity cannot sign every append, so it signs once, offline, a certificate for the node's key.

**Certificate.** The provider's identity signs, offline (`agent-cli`, the provider key never leaves the Agent), with its present Ed25519 key (`Keys.CurrentKey[account]`, or the account's own key when there is none), a message of the form `openinfra-queue-replica-cert-v1 || genesis (32) || provider account (32) || node key (32) || u8 length || purpose || issued_at (u64 BE) || not_after (u64 BE)`. The purpose is `queue replica`. The validity is at most 7 days from `issued_at`, compared in whole seconds (QG24, QG28). A short default limits what a stolen node key can do before the provider rotates.

**Node key.** The queue node holds its own Ed25519 key in a 0600 file it creates itself. Nothing else signs for the node. The file is `replica.ed25519` in the node's directory, holding the 32-byte seed in hex.

**Rotated identity.** The certificate names the provider's account, not its key, so the account is the same before and after a rotation. After a rotation the certificate is issued again, signed by the new present key, and the producer verifies it under that key. A certificate signed by the old key is refused at once against the new key, so a rotation never leaves an old vote standing. The registry value read is `Keys.CurrentKey[account]` (or the account when there is none), read at the finalized head.

**Confirmation.** A replica answers an append with its signed status, `replica_key` (the node key), `status` and a signature over `openinfra-queue-confirm-v2 || genesis || provider account (32) || entry hash || sequence (u64 BE) || status (u8)`. Status `0x03` (durable and caught up) is the only one that votes. A reply that is unsigned, unsigned for this chain, or for another status does not vote.

QG47: the node signs its provider account into the confirmation, so a node key that two providers list signs for one of them, and only that provider counts. A shared key does not block the append (the producer's check refuses nothing for it). This changes the signed message: the shared vector and the message formula above are the contract.

**Producer check.** The producer reads the provider's current key from the finalized registry for the provider account, verifies the certificate (genesis, provider, purpose, validity window, signature), caches it, and then verifies each reply with the node key. A rotated provider key invalidates the old certificate at once. An expired or missing certificate means no vote.

**Shared vector.** `control-plane/internal/queuereplica/testdata/replica-cert-vectors.json` is the same file as `provider-agent/crates/agent-core/testdata/replica-cert-vectors.json`. The Go and Rust tests both check the message bytes and the signatures against it.

**Built here.** The node's key file is created by `InitNodeKey`, the one-time init, which refuses a key that exists (a lost key needs a new certificate, QG31). It is 0600 and a link or a file open to others is refused (QG29). The node signs a confirmation only when the entry is durable and the store says the replica is caught up.

The caught-up state is one rule (QG30 to QG36). A replica is caught up only if:

1. the node key and the empty state were created by one init, `queuenode.InitReplica`, which refuses when a key exists or the state holds anything, and writes the empty tip file and the marker;
2. the state directory (tips and key) is separate from the store directory, and the key is in the state directory;
3. the tip file parses after cutting only a torn tail; damage before the tail is lost (the tail is cut at open, before anything is appended);
4. every chain that holds entries has a tip record, and no record is ahead of its chain or names another entry at its sequence;
5. the marker exists.

Any other state removes the marker at open, and the node signs nothing until a repair (not built). A torn tip is cut and the replica stays caught up only when the store is ahead of exactly that one chain, by exactly one entry (the store is synced before the tip). A damaged length before good records is lost, never cut. Each tip record holds the chain's first retained sequence, written before a segment file is removed; a chain whose files start above it is lost. Each chain's first record (sequence 0) is durable before its first segment. At open, a tip that went back behind the store is raised to the store's tip. A rolled-back tip file is therefore safe at that moment, and a later loss of the store's tail is seen at the next open. A whole-node restore from an old backup (store, state and key together) cannot be detected locally. A new key is not a new member: a provider that lost or restored its disk and runs InitReplica gets a certificate and a caught-up marker for an empty state, and can then confirm a different entry at a sequence it had already confirmed (QG37). So a restore is not safe with a new key and a new certificate alone. Until a repair exists, the producer refuses a certificate older than the last one it saw for that provider, pins one node key per provider and queue version (another key of that provider does not vote), and sets aside a key that has gone back from what it had confirmed. The repair slice adds the start comparison: after every start and init, a replica votes only once three of the four other replicas have given their tips and none is ahead. A node starts by loading its key only; a missing key is an error, never a new one.

The tip file is compacted to one record per chain at open (QG36). A size-triggered compaction is not built yet.

`AppendResponse` carries `replica_key`, `status` and `signature` (fields 2 to 4, empty when unsigned), and `ReplicaCertificate` serves the certificate. The node refuses at construction a certificate for another key, chain or provider, and logs a certificate that ends within 48 hours (QG32). The `queuenode` binary takes `--node-key-file` and `--certificate-file` together: with both the node signs and serves its certificate; with neither its replies are unsigned and never vote. It refuses to start with an expired certificate, and stops signing when the certificate ends while it runs.

Transport (QG77): the queue node listens on loopback without TLS, and `tenantctl queue send` asks for TLS 1.3 at any other address. Nothing in the repository yet connects the two: the Agent does not serve the queue. Before a real network, a TLS listener on each replica and the matching client setting must both land, and this ADR must name the owner of that step.

**Not yet built.** The `agent-cli` command that writes a certificate, the repair path that brings a replica that lost its state back to caught up, and the producer's fan-out (one vote per provider, QG26; the certificate checked again at each append, QG27).

## Amendment 2: repair of a replica that is behind (QG56, design, proposed)

A replica that missed entries refuses the next send (its store has a hole), and stays behind until repaired. The repair replays
the missing entries from healthy replicas, in order, and each replayed entry is checked before it is stored.

- Who asks: only a provider of the queue's replica set. The request is signed by the caller's node key, and the caller attaches
  its replica certificate (provider-signed, naming that node key). The answering node checks, in this order: the certificate's
  provider is in the admitted replica set (no chain read); the caller's limit and replay record (QG83, QG91); then the chain read,
  where the certificate must verify under the provider's present key at the finalized head, must be unexpired, and the
  request's node key must be the certificate's. The provider's account key never signs a request and never sits on a queue node.
  The signed request names the answering node's provider as its audience and holds the challenge and a time, so another node
  cannot reuse it. The producer does not ask and is not named here. A healthy replica answers only those callers, and only within
  a limit on entries and bytes per answer. No lease is checked: membership of the set replaces it.
- Entries: the behind replica sends a challenge (random nonce, its own provider account, the queue id, the range [from, to]).
  Each healthy replica answers with its present key: "I hold entry N with body hash H", the block height it read at (within a
  fixed window of the finalized head), the challenge and the range in the signed bytes. The answer does not carry the body.
- Check: the behind replica counts W answers from distinct providers of the replica set (itself not counted), each signed with
  the provider's present key read at its own finalized head, the same way as a send. Answers must agree on the body hash.
- Body: the replica takes the body from one agreeing answer, or from the peer read (option (a)), and verifies the producer's
  composite signature and the entry hash. Then the sequence must be the next one (no hole), and the entry is stored.
- Stop: the first entry that fails any check is not stored, and the entries before it stay. The replica reports what it holds
  and stays behind until a later repair.
- Fork: if the local store holds a different entry at a sequence in the range, the repair refuses and reports a fork.
- Freshness: an answer outside the height window, or with a challenge or range that does not match, does not count.

Open points for review: the height window length, the answer size limit, and whether a body read from a peer is counted as an
answer or only as a source.

### Chain reads for a repair certificate are bounded (QG98, amendment 2)

The repair caller's certificate is checked against the provider's present key, read from the chain. To keep strangers from
making the node ask the chain without end:

- A request whose certificate names no member of the replica set is refused with no read.
- The present key of each member is read at most once every five seconds, shared by all requests, with one read in flight at a time.
- A cached key is used only while its last successful read is no older than 60 seconds. When a read fails and the last key is
  older than that, the repair is refused.
- Test: a thousand forged certificates that name a member cause one read, and a real member still gets through.

### A replica that lost its disk does not vote again (QG89, QG100, QG101, amendment 2, proposed)

A replica whose disk was lost stays out of the vote. The node has no code that writes its caught-up marker again, and
the restore code that would have done so was removed (QG100, QG101): a replica that lost its disk cannot get its vote back
by repairing itself. The first version gives one way only:

- The owner replaces such a replica with another one: a new provider and node key, a new certificate, and the replica set
  committed on chain (a new queue or a new bundle version, as the owner's admission requires). The lost replica is no longer
  in the set and never votes again. A replica that is only behind is repaired by the repair loop, not replaced.
- A replica that was lost is never signed up again under its old key or old certificate.
- Until the owner replaces it, the replica answers repair requests (it holds entries) and signs no confirmation.

Open: no `tenantctl` command does this replacement today. The owner's step is to publish the new commitment, and that command
does not exist yet, so the replacement is a manual, not a supported, step until it is built. This is the QG89 answer for the
first version.

## Amendment 3: TLS for the queue nodes (QG77, design, proposed)

The queue node listens on loopback without TLS (QG77). This amendment is the design for the first real network. No code follows
until it is accepted.

Decisions:

- **TLS 1.3 on both sides** (QG92). Both the node and its client require TLS 1.3. The TLS session ends in the node itself. The
  node key is never given to a proxy or a sidecar.
- **The replica certificate travels inside the TLS handshake** (QG93). The node's certificate chain carries the replica certificate
  (provider-signed, naming the node key, purpose and expiry). The client checks everything before it sends a request: the chain
  names the provider it expects, not just any member of the replica set. There is no fallback to a plain connection.
- **No rotation counter.** The replica certificate is signed by the provider's present key. A retired key can never sign again, so a
  certificate under it can never become valid again, and the format does not change.
- **Renewal by the Agent** (QG94). The certificate ends after seven days at most. The Agent renews it itself, only for the node key the
  operator chose, and never automatically after a key theft. A theft is handled by the operator.
- **Check after connecting** (QG95). The client checks the certificate again once the connection is up, so a connection does not
  outlive a rotation. If the chain cannot be read at that point, the client refuses.
- **Check at an interval** (QG103). The client also checks the certificate again at a regular interval while the connection is
  open, not only on connecting. The interval is set by the design before the first real network; a certificate that fails the
  check closes the connection.
- **Public listening** (QG96) is a separate option, off by default, with per-caller and per-node limits and a load test before it
  is switched on. Opening a port is the owner's decision.
- **Curves** follow the project's list: hybrid post-quantum key exchange first, not X25519 alone (ADR-048).

Open until accepted: the exact certificate fields and their encoding, and the renewal trigger.

## Required before the queues are switched on

- The replacement command (QG100, QG101): the owner replaces a replica that lost its disk with a new provider and key, a new
  certificate and a new committed replica set. It is a supported command, not a manual step. It is built after the runtime
  branch, and it is not needed for the repair PRs.
- TLS on each replica and the matching client setting (amendment 3, QG92 to QG96 and QG103).
- The five-process proof of repair, run with real programs and real keys (QG99), before the repair path merges.

## Amendment 4: replacing one replica of a queue (design, proposed, no code)

A replica that is lost is replaced by a new one, with the queue's entries carried over. Nothing here is built yet. Quorum numbers
as in this ADR: R = 5 replicas, W = 3 confirmations. Entries form one hash chain per (queue_id, producer_key) (ADR-060), so every
sequence below is counted per producer key.

Steps, in order:

1. **Freeze.** The owner signs a freeze for queue Q at version v. Each survivor that receives it writes it to disk, then answers
   with a signed freeze statement: for each producer key, its tip (sequence and entry hash). From then on it accepts no append
   under v. It still serves reads, receives and acks. The freeze needs at least three of the four survivors to answer. With fewer,
   the owner aborts and nothing has changed. A freeze statement is not a confirmation and counts for no vote.
2. **Fix P, per producer key.** For each producer key k, P(k) is the highest sequence s such that at least two of the answering
   survivors' signed tips for k reach s, and a frozen survivor holds a body at s with a valid producer signature and a valid chain
   link. Two signed tips are needed, not one, so a single survivor cannot raise P by signing a high tip. Why this covers every
   confirmed entry: a confirmed entry sits on at least two of the three answering survivors when the lost replica is one of the
   five. P(k) is never higher than the highest tip any answering survivor signed for k.
3. **Carry over.** During a freeze, a survivor's repair takes every body up to P(k) that verifies (producer signature, chain link,
   the answering node's certificate) from any frozen peer, even if one peer holds it. This is a rule for the freeze only; it
   does not return a vote to a replica that lost its disk (QG100). Two valid bodies at one sequence are a fork: both are kept,
   the fork is reported with both producer signatures, and nothing is chosen here. Whether one of them carries a W-confirmation
   proof is a fact about the queue's history and is recorded as it is, not decided by the replacement (QG117).
4. **Commit.** The owner signs version v+1 with the new replica list, P(k) for each k, the hash of each answering survivor's freeze
   statement, and the fork report from step 3. It puts the commitment on chain. The chain refuses the commit unless three
   survivors' freeze statements are present and each has a tip reaching P(k) for every k, counted as in step 2.
5. **Newcomer.** The newcomer stores what it receives. It casts no vote that counts until it holds every entry up to P(k) for
   every k and reads not-held after P(k). Then it writes its caught-up marker, as in repair. Its marker and its votes are not
   freeze statements, and they do not count toward the freeze.
6. **After the commit.** The survivors act on v+1 only, once the chain shows it. A node frozen at v that sees v+1 moves on, and
   never returns to v.

Why no two sets can confirm under different versions at once (QG110): this is not a claim that two groups cannot confirm at the
same time in general. It holds because of the freeze. Three of the four survivors refuse appends under v once they have answered,
so at most one survivor, plus the lost replica that cannot answer, can still confirm under v. That is one vote, short of W = 3.
Under v+1 the newcomer and the survivors start only after the commit, and the newcomer votes only after it holds every P(k) entry.
Safety therefore rests on the freeze plus step 2's two-tip rule, not on a claim about disjoint quorums.

Stopping halfway:
- Before the commit: the owner signs an unfreeze at version v, and survivors resume appends. Nothing is lost; the owner retries.
- After the commit: the survivors carry on at v+1; they need three of them caught up to P(k).
- Never neither: before the commit the old set is the only one that can confirm, and after it the new set is.

Cases the design must answer:
- **A producer signs two bodies and blocks the change (QG109).** The change does not wait for the producer. The freeze statements name
  each survivor's tip per producer key, so two bodies at one sequence are seen as a fork at or below P(k), both kept and reported.
  The commit goes on. The producer's own chain stops (ADR-060 fork rule); the queue does not.
- **A survivor raises P without end (QG113).** A single survivor cannot raise P(k): step 2 needs two signed tips that reach s, and
  a survivor cannot invent a body, since a body needs the producer's signature. A producer who gives a body to one survivor only
  does not move P(k) either, unless a second answering survivor's signed tip reaches it. If a producer's friendly entries reach
  only one survivor, P(k) stays below them, and those entries are carried over only if a second survivor also holds them.
- **A replica that lost its disk speaks (QG111, QG115).** Its statement is neither a freeze statement nor a vote, and the commit
  does not count it. The newcomer's vote counts only after step 5. Neither path returns a vote to the lost replica (QG100).
- **Two valid bodies at one sequence (QG117).** The replacement chooses neither. Both are kept and reported. A body counts as
  confirmed only with its own W-confirmation proof (W signed confirmations for that body). If both bodies have such a proof, the
  producer or a survivor signed two confirmations for one sequence, and that is reported as a fork with both proofs. The proof of
  confirmation decides between two bodies, never the order in which survivors answered.

The producer sees "this queue is being replaced, try again" while frozen. It never sees an acknowledgement for an entry that is not
confirmed under v.

Open: the freeze, unfreeze and statement formats (signed core, domain strings); the producer's status code; the owner's resume
command; whether P(k) must be computed on the newcomer's side as well, once it holds the bodies.

Corrections in this text, against the review of 23 Dec (QG109 to QG117):
- QG109: P is counted per producer key, not as one global sequence (step 2).
- QG110: the "two groups cannot confirm at once" claim was false as first written; it is restated with the actual reason (above).
- QG111 and QG115: freeze statements and newcomer votes are kept apart from votes, and the lost replica gets no vote back (steps 1, 5).
- QG113: P needs two signed tips per sequence, so one survivor cannot raise it (step 2).
- QG117: a fork is reported with its proofs; the replacement never chooses between two bodies.
