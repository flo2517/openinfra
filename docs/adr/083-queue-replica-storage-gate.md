# ADR-083: Storage gate for the replicated queue log (Stage Q2)

## Status

Proposed (2026-12-23). Technical; the coordinator may accept it under Florian's delegation. It authorizes no code by itself.
Refs #351. Needed before Stage Q2 (ADR-070) can store an append on more than one node.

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

## Options

1. **Segment files on the queue node (recommended).** Reuses the accepted Q1 store, so the code and its tests exist.
   Adds the durability rules above, each with a test.
2. **An embedded key-value store.** Rejected: a new dependency and a second on-disk format, with no benefit over an
   append-only log for a chain that only grows.
3. **PostgreSQL.** Rejected: ADR-043 removes it from the authority role, and ADR-060 requires a new gate ADR for it.

## Tests required before Q2 code is merged

- S1: an acknowledged append survives a kill -9 immediately after the ack (fsync before ack).
- S2: a torn tail written during a crash is dropped on restart, and the chain before it still verifies.
- S3: a fork is recorded as a signed rejection and survives a restart.
- S4: a repaired entry is verified before it is written; a wrong entry is refused and nothing is written.
- S5: the store ships off by default, behind the same flag as Q1.

## Consequences

- Stage Q2 (ADR-070 R1 to R4) can start on this store once this gate is accepted.
- The quorum protocol needs three independent operators (ADR-060 Q6). The testnet has one, so a queue refuses to start with
  fewer. That floor is a real-network decision and stays Florian's (it is not part of this gate).

## Open for review

- Whether a replica's segment directory needs its own quota, separate from ADR-068's. Proposed: no, reuse ADR-068.
