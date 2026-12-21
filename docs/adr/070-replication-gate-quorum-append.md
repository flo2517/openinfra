# ADR-070: Replication gate for quorum appends to a queue log

## Status

Accepted (by the repository owner, 2026-12-21, via the project's decision card: option 1, the R=5, W=3 single-writer quorum). Acceptance authorizes the protocol only; it authorizes no code, and the queue store still needs its own storage gate. It is the replication gate that ADR-060 §4 and its Out of scope section
name for the leaderless quorum append (R=5, W=3). Refs #351.

**Numbering note.** `069` is not on `main` or on any open PR branch when this was written. `068` is accepted
(storage nodes, #58) and `067` is accepted (caller authentication).

## Context

ADR-060 accepted the queue model: a per-producer, hash-chained, signed log, stored on `R` queue nodes run by at least
three operators, with a write quorum `W` and leaderless appends (Q6, Q7). It also said the consensus or quorum
protocol needs its own ADR before any replicated store is built.

Checked against the source on `main` (afd39e5) and the accepted ADRs:

- ADR-068 (#58, accepted 2026-12-21) defines `r = 3`, `w = 2` for **blobs**: an immutable object, written once,
  verified by its `blob_id`, with `repair` copying it to another holder. It does not define appends, ordering,
  consumer leases, or a log that grows over time. It does not satisfy the queue store's gate.
- ADR-067 (caller authentication) covers how a caller proves its identity to an Agent. It does not cover replication.
- No queue store exists. `control-plane/internal/eventlog` is an append-only log, but it is in PostgreSQL,
  which ADR-043 removes from the authority role. It cannot be the replica store.

## Decision

### 1. Single writer per producer chain: no consensus

Each `(queue_id, producer_key)` has exactly one writer, the producer, and each entry carries the hash of the one
before it (ADR-060 §2). The producer assigns sequence numbers. Two appends with the same sequence and different
content are a fork, and a fork is a producer fault that a replica can prove. No two parties ever need to agree
on the next number, so the append path needs no leader, no election and no consensus.

Consequence: the quorum protocol is a write-acknowledgement rule plus anti-entropy, not Paxos or Raft.

### 2. Append rule

- The producer sends the signed entry to all `R` replicas in parallel.
- A replica accepts an entry only if: the producer signature is valid (ADR-060 §3, composite), `sequence` is
  exactly one more than the replica's stored tip for that producer, and `prev_entry_hash` equals the tip's hash.
- An entry with sequence equal to the tip, same content, is an idempotent success. Same sequence, different
  content is a fork: refused, and the replica keeps both as a signed rejection record (ADR-060 T6 rejection log).
- The producer treats the append as durable after `W` acknowledgements. With fewer than `W` reachable, it returns
  `degraded-quorum` and never success (ADR-060 T2).

### 3. Gaps and repair (anti-entropy)

- A replica that is behind for a producer holds a prefix of its chain. It is repaired by copying missing entries
  from any replica that holds them, verified by `VerifyProducerChain` (`control-plane/internal/queueentry`).
- Repair never needs the producer online: entries are self-verifying by signature and chain.
- Repair runs in the background and reports the number of replicas behind, so degraded state stays visible.

### 4. Reads

- A consumer reads from any replica. It accepts an entry only if it verifies. A stale replica can only be
  behind, never wrong, so a read can be incomplete but never forged.
- A consumer that needs the latest entry reads from `W` replicas and takes the longest verified chain.

### 5. Membership and placement

- The replica set is chosen by the queue owner at creation and written to the queue's commitment (ADR-060 §5).
  Replica discovery uses provider keys already on chain and bounded locators, as ADR-060 §5 says.
- Membership changes are a new queue commitment with a higher version. Entries are not moved between sets by
  consensus; repair copies them.
- Three independent operators is the floor (ADR-060 Q6). A queue refuses to start below that.

### 6. What this does not solve

- It does not give total order across producers or queues (ADR-060 Q2).
- It does not prevent a producer from forking its own chain. It only makes a fork provable.
- It does not stop a colluding majority of replicas from withholding. That is the operator-collusion limit of
  ADR-012 §2 and is stated, not solved.

## Options for the owner

1. **Accept this single-writer quorum protocol** with R=5, W=3 (ADR-060 Q6 as accepted). Recommended. It needs
   no consensus, and the tests T1 to T3 in ADR-060 can be written directly against it.
2. **Start at R=3, W=2** for the first testnet, matching ADR-068's blob defaults. Survives one replica loss, and
   the floor of three operators still applies. Moves up to R=5 in Stage Q2. Smaller, but changes the replica
   count that ADR-060 Q6 accepted.
3. **Require a consensus log** (leader or BFT) for appends. Rejected: adds an authority that ADR-043 removes and
   gives no benefit, because there is a single writer per chain.

## Tests required (before Stage Q2)

- R1: a fork by one producer is refused by at least `W` replicas and recorded as a signed rejection.
- R2: a replica missing a tail is repaired from another replica and `VerifyProducerChain` passes after repair.
- R3: with `R - W` replicas killed after a quorum ack, the acknowledged entries are readable from the survivors.
- R4: with fewer than `W` replicas reachable, the append returns `degraded-quorum`, and no partial success is reported.

## Consequences

- Queue Stage Q2 has a protocol to implement. It still needs the storage gate for the queue store itself, which
  ADR-068 does not satisfy (see Context).
- No `AGENTS.md` prohibition is lifted by this ADR alone.
