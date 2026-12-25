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
- **The replica certificate travels inside the TLS handshake** (QG93). The node presents the certificate described below. The
  client checks it before it sends a request: it names the provider the client dialed, not just any member of the replica set.
  There is no fallback to a plain connection off loopback.
- **No client certificate** (QG124). The handshake asks for none and checks none. A caller without a replica certificate (a
  tenant or a producer) connects the same way. A replica that calls another node carries its own certificate inside each signed
  message, and the node checks it there, per call.
- **No rotation counter.** The replica certificate is signed by the provider's present key. A retired key can never sign again, so a
  certificate under it can never become valid again, and the format does not change.
- **Renewal by the Agent** (QG94). The certificate ends after seven days at most. The Agent renews it itself, only for the node key the
  operator chose, and never automatically after a key theft. A theft is handled by the operator.
- **Check after connecting** (QG95). The client checks the certificate again once the connection is up, so a connection does not
  outlive a rotation. If the chain cannot be read at that point, the client refuses.
- **Check at an interval** (QG103). The client also checks the certificate again at a regular interval while the connection is
  open, not only on connecting. The interval is one minute (`RecheckInterval`). A certificate that fails the check closes the
  connection. If the chain cannot be read at that moment, the client refuses it as well: the check is not skipped.
- **Public listening** (QG96, QG123) is a separate option, off by default: the node refuses any listen address beyond loopback
  unless `--listen-public` is given and TLS is set. The flag's help says that per-caller and per-node limits and a load test
  come first. Opening a port is the owner's decision.
- **Curves** follow the project's list: hybrid post-quantum key exchange first, not X25519 alone (ADR-048).

Encoding of the node's certificate (QG93, provisional):

The node presents one X.509 certificate, self-signed by its Ed25519 node key, valid as long as the replica certificate. The
replica certificate, in its own encoding, is the DER OCTET STRING of the extension 1.3.6.1.4.1.99999.1.1, not critical. A
client checks the replica certificate and the handshake's proof of the key; it doesn't check the self-signature, names or a
certificate chain. The client then refuses any bytes after the extension's value. The extension number is provisional and
changes, on all nodes together, before the first real network.

Repair answers carry the certificate (QG99, amendment 3):

- A repair answer carries the answering node's replica certificate (field 7 of RepairAnswerResponse). An answer without one
  is refused, and it counts for nothing.
- The asker accepts an answer only when the certificate is at most 4096 bytes (checked before it is parsed), names the provider
  the asker dialed, names the queue's genesis as its group, carries the node key the answer is signed with, and verifies under
  that provider's present key at the asker's own head.
- The members of a repair are the node keys these certificates prove, not the provider keys. Before this rule the repairer
  compared answers with the account key, so no real repair could succeed; the tests passed only because they supplied the node
  key as the present key.
- The five-node tests use the account key as the present key, as the chain does, and a rotated provider's old certificate does
  not verify.

Start-up repair and the repair command (QG102, QG99 proof):

- After it starts, a node asks each chain of its bundles for the sequence after its tip once. A replica that restarted behind
  has no append to refuse, so without this it would wait for traffic. A quorum that holds nothing there ends the chain at once.
- The repair command refuses to run unless its store and state directories already exist, every option is given (the state
  directory included), and no running node holds the state directory's lock. Each of these removes a vote for good otherwise.
- Proof, with five real queuenode processes built from this tree and real keys: TestQueueRepairAcrossRealProcesses (in
  cmd/tenantctl). A replica stopped during two sends comes back with no new traffic, repairs itself, and confirms the next send
  with all five.

Open until accepted: the exact certificate fields and their encoding, and the renewal trigger.

## Required before the queues are switched on

- The replacement command (QG100, QG101): the owner replaces a replica that lost its disk with a new provider and key, a new
  certificate and a new committed replica set. It is a supported command, not a manual step. It is built after the runtime
  branch, and it is not needed for the repair PRs.
- TLS on each replica and the matching client setting (amendment 3, QG92 to QG96 and QG103).
- The five-process proof of repair, run with real programs and real keys (QG99), before the repair path merges.

## Amendment 4: replacing one replica of a queue (accepted 2026-12-25, no code yet)

Status: Accepted on 2026-12-25 by the owner (Florian), through the coordinator. Acceptance authorizes the design only: the code
follows in its own PR, after the certificate renewal and the public-listen limits, and opening a port to the internet is a
separate decision that this acceptance does not cover.

A replica that is lost is replaced by a new one, with the queue's entries carried over. Nothing here is built yet. Quorum numbers
as in this ADR: R = 5 replicas, W = 3 confirmations. The log is one hash chain per (queue_id, producer_key) (ADR-060), so tips,
P and every proof below are kept per producer key. A confirmation signed under this queue must name the queue version it counts
under (the signed confirmation gains a version field; the format is open, see below).

Steps, in order:

1. **Freeze.** The owner signs a freeze for queue Q at version v, with an attempt number and an end block. The end block does not
   thaw a replica (see "Replays and the end block" below). Each survivor writes the
   freeze to disk, refuses appends under v, and answers with statement 1: its tip per producer key (sequence and entry hash). A
   survivor keeps its attempt number on disk and refuses any freeze, statement or unfreeze with a lower number (replay). The owner
   asks all four survivors. Three answers are the minimum, and they go on only when the owner accepts the risk stated in step 4.
   A freeze statement is not a confirmation and counts for no vote.
2. **Carry over.** Each answering survivor takes from any answering peer every body up to the highest tip it has seen, and keeps
   each one that verifies (producer signature, chain link, the answering node's certificate). Two valid bodies at one sequence
   are a fork: both are kept and reported with their signatures. Carry-over does not give a vote back to a replica that lost its
   disk (see the replica that lost its disk in Amendment 2).
3. **Statement 2.** After carry-over, each answering survivor signs statement 2: "I hold every body up to P(k), for every k", and
   names the set of answering survivors it has the bodies from. A tip counts for P only once its bodies have reached two other
   answering survivors within a set time. A survivor that names a tip and does not deliver is left out. Statement 2 counts only
   from a replica that holds its caught-up marker (step 5 below); a replica that lost its disk may give bodies, but its statement
   counts for nothing.
4. **Fix P and commit.** P(k) is the highest sequence, per producer key, that counts under step 3. The owner signs version v+1 with
   the new replica list, P(k) for each k, the hashes of the statements, and the fork report. Before it signs, the owner asks the
   producer for its last proof of confirmation (three signed confirmations under v) per chain. A P(k) below that proof is refused,
   and the owner aborts. This is the floor that stops a confirmed entry from being dropped. It also covers the case with three
   answers: if the one missing survivor holds the only honest copy of an entry and an answering survivor hides it, the floor refuses
   the commit. The chain stores a 32-byte commitment and the version. It does not check the statements. The replicas, the newcomer
   and the producer refuse a v+1 bundle without three valid statements 2.
5. **Newcomer.** The newcomer writes a per-queue state "joining at v+1" before it answers anything. It is not caught up for the
   node as a whole, so a node that serves other queues cannot vote for Q through it. It stores what it receives, and it casts
   no counted statement until it holds every entry up to P(k) from the start point that step 6 names. Then it writes the
   caught-up marker for Q. A replica that lost its disk never gets its marker back for Q. It is refused in every later set of the
   queue.
6. **Retention.** A replica may have removed old files, so "every entry from the beginning" may be impossible. Each producer's start
   point is the lowest sequence that the newcomer receives from any answering survivor in an unbroken chain of entry hashes up
   to P(k), each entry naming the hash of the one before it. Nothing is trusted for this: a start that a survivor states but does
   not deliver counts for nothing. Receipts and acks come along when the bodies do. Where they do not, a message may be delivered
   again; the consumer's record is the reference, not the producer's.
7. **After the commit.** The survivors act on v+1 only, once the finalized chain shows it. A node frozen at v that sees v+1 moves on,
   and never returns to v.

Why four answers (and why three is a risk the owner takes). With four survivors and one liar, a confirmed entry that was held by
its confirmers still reaches P: the honest holder's tip names it, and two others get the bodies in carry-over. With three
answers the honest holder can be the one that did not answer; then step 4's floor is the only thing that protects the entry, and
the commit is refused if the owner's proof is above P.

Why confirmations under v do not collide (corrected). After three of four answer, up to two survivors are unfrozen: the one that
did not answer, and the lost replica if it comes back. Confirmations under v can therefore still gather votes, so the claim that
only one old node can confirm is withdrawn. Two things stop a collision instead: the producer counts only confirmations under v
at the finalized head (the version is in the signed confirmation), and a confirmation under v that is not in P(k) is caught by
the floor in step 4. No unfreeze may follow a commit that was signed, until the finalized chain shows that it can no longer land
(era over or nonce used). Otherwise an entry can be confirmed under v beyond P.

Stopping halfway:
- Before the commit is signed: the owner signs an unfreeze with a higher attempt number, and survivors resume appends. Nothing is
  lost; the owner retries.
- After the commit is signed: no unfreeze. The survivors carry on at v+1 once it is finalized; they need three of them caught up to P.
- Never neither: before the commit the old set is the only one that can confirm, and after it the new set is.

Cases the design must answer:
- **A producer signs two bodies and blocks the change.** The change does not wait for the producer. Two bodies at one sequence are a
  fork at or below P(k): both are kept and reported. The body with three valid confirmations wins. Without a proof, P(k) for that
  producer is the last common sequence, both bodies are kept, and neither is served. The producer's own chain stops (ADR-060 fork
  rule); the queue does not.
- **A survivor raises P without end.** A survivor cannot invent a body, since a body needs the producer's signature. One signed tip
  counts for P only after its bodies reach two other survivors. A survivor that holds real bodies and keeps them to itself
  therefore cannot raise P, and three statements 2 are needed to commit.
- **A replica that lost its disk speaks.** Its statements count for nothing. It may give bodies.
- **Replays and the end block.** Freeze, statement and unfreeze carry an attempt number that only rises, stored on the replica's disk,
  and an end block. The end block never thaws a replica by itself. After it, a replica that did not have the freeze no longer accepts that freeze order; a replica already frozen stays frozen until a newer unfreeze (higher attempt number) or v+1 is finalized. An old
  unfreeze or statement cannot wake a replica in the middle of a later attempt. This replaces any reading of step 1 that lets a
  freeze lapse at its end block.

The producer sees "this queue is being replaced, try again" while frozen. It never sees an acknowledgement for an entry that is not
confirmed under v.

Open: the freeze, unfreeze, statement and confirmation formats (signed core, domain strings, the version field in the confirmation);
the producer's status code; the owner's resume command; the set time in step 3; the retention rule in step 6 in full.

### Rules added before acceptance (Amendment 4)

These sentences are normative. They take precedence over any looser wording above.

- **The end block never thaws a survivor by itself.** After a freeze's end block, a replica that did not have the freeze no longer accepts that freeze order. A replica already frozen stays frozen until a newer unfreeze (higher attempt number) or v+1 is
  finalized. The owner's tool writes "commit signed" to its disk before it signs, so a restarted tool never signs an unfreeze
  after a commit.
- **The newcomer's start point needs no trust.** Each entry names the hash of the entry before it. The newcomer asks every
  answering survivor, and starts at the lowest sequence delivered in an unbroken chain of hashes up to P(k). A start that a
  survivor states but does not deliver counts for nothing.
- **A freeze may copy an entry past its deadline.** ADR-060 Amendment 4 forbids copying an entry past its deadline. For a freeze's
  carry-over only, that rule is lifted, so the history is kept. Such an entry is marked as copied past its deadline, and it is
  delivered with the note that it expired. Both texts carry this exception: this one and ADR-060 Amendment 4.
- **Once the producer has given its last proof, it counts no confirmation under the old version** until v+1 is finalized or the
  attempt is given up. The producer writes this state (the attempt number) to its disk before it answers the owner.
- **The producer keeps its last proof.** Its state today holds only the last sequence and hash. It will also hold the three
  signatures of its last confirmed entry. If the proof is missing (an entry sent before this change, or a lost producer state),
  the owner is told that there is no floor, and must accept that before the commit is signed.

Further precision:
- Statement 2 carries the hash at P(k), not only its number. Three survivors on two branches could otherwise state the same P.
- A survivor does not know P when it signs statement 2. It states the highest sequence and hash it holds without a hole, and P(k)
  is computed from three of those statements.
- Two bodies that both have three confirmations: both are reported, and none is served.
- A replica refuses any request that names another queue version than its own.
- For messages delivered again, the reference is the consumer's record, not the producer's.
- Between "the two sets are both stopped" and the commit, neither set can confirm. That is the aim of the freeze.

## Amendment 5: settled state across replicas (accepted 2026-12-25)

Status: Accepted on 2026-12-25 by the owner (Florian), through the coordinator. Acceptance authorizes the design only: the code
follows in its own PR, and nothing in it opens a listener to the internet. It adds a route and a rule for entries a replica holds but missed the consumer's
acknowledgement of, and for entries the other replicas have already removed.

**Problem.** An acknowledgement reaches a replica only with a repair answer for a missing entry. A replica that holds
the entry and was down when the consumer acknowledged it asks nothing, so it never frees the segment, and its quota
fills. A consumer's signed ack cannot be passed on: the signed request is bound to one provider and one time, and a key
rotation makes an old ack unverifiable. A replica that removed an entry answers "expired" with no state.

**Decision (proposed).**

1. **A new route `SettledState`.** It has the same gate as the repair answer: the caller must be a provider of the
   queue's replica set with its certificate, and the same limits and replay record. A question names up to 64
   sequences from one sequence, the asker's challenge and the hash it holds for each. An older node has no such route
   and answers Unimplemented, which the asker counts as undecided.
2. **The answer is a statement by a replica.** It is signed by the node key over its own domain
   (`openinfra-queue-settled-v1`), and names the provider, the queue, the producer, the challenge, the finalized height,
   the first sequence still kept, the listed consumers in account-byte order, and for each sequence: whether it is held,
   its hash, and each consumer's state (open, acked, dead-lettered). A node that is not caught up, cannot read the
   admission or has no signer answers an error, never "open".
3. **Settled.** An entry is settled for a consumer when three distinct providers, each with its own node key, state the
   same settled value for the same hash, which must be the hash this replica holds. If acked and dead-lettered each
   have three, the answer is not settled and nothing is written. If neither has three but at least three providers
   say acked or dead for this hash, the entry is dead-lettered, so it stays readable here; otherwise it stays open.
   This replica's own state is not counted in these three, and a state it already holds is never changed by an answer.
   An answer is kept only if it passes the same height window and signature checks as a repair answer.
4. **Freed elsewhere.** Three providers whose first retained sequence is above a sequence say that it is gone there.
   The entry then counts as settled for the free only, and only past this replica's own retention. No state is written
   for it.
   **Against ADR-060 Amendment 5, "Space".** That amendment frees a segment only when every entry in it is acked by every
   consumer on the policy's list. Rule 4 frees an entry with no ack from any consumer, once three providers say it is
   gone. The two cannot both stand. This amendment is Proposed: if it is accepted, ADR-060 Amendment 5 needs a matching
   sentence, and that change is for Florian to accept. ADR-060 is not edited here.
   **A consumer added later.** An entry freed under rule 4 is not kept for a consumer added to the policy after the mark,
   and this replica cannot restore it for that consumer. Decided 2026-12-25 by the owner (Florian): the owner may add such a
   consumer, with a notice. The command that adds it states from which sequence the consumer starts, and the freed entries
   before that sequence are not delivered to it.
   **Providers that are only late.** A provider that has not caught up shows the entry as not held, but its first
   retained sequence is not above it, so it is not counted. Only a provider that has freed the entry counts.
5. **Walk and limits.** The asker walks the whole queue, a window at a time, not the same oldest sequences each round
   (so that a replica that is far behind is not starved). Each answer is limited and checked before any of it is kept:
   the sequence range, the count, the signature, the node key, the provider and the challenge.
6. **Fewer than three.** With fewer than three agreeing providers nothing is freed and nothing is written, and the
   replica reports itself behind for that sequence. An entry is never dropped on fewer than three answers.

**Limits to state.** Three replicas out of five that lie together can settle an entry. They could already lose it.
A replica can still be behind for a time after an upgrade; old acknowledgements are counted like any other.

**Consequences.** One route is added to the queue protocol (additive; older nodes ignore it). The asker's decision and
its tests are a second change; this amendment is accepted only after the route's review.
