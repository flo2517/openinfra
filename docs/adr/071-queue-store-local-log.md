# ADR-071: Queue store: local append-only log on queue nodes

## Status

Accepted (by the repository owner, 2026-12-21, via the project's decision card: option 1, segment files reusing ADR-068's transport and quota). Acceptance lifts the storage gate for Stage Q1 only; the store ships off by default. It is the storage gate that ADR-060 §4 and its Out of scope
section say a queue store needs under ADR-012 §6, and it is the gate for Stage Q1 (one node, one replica,
labelled non-durable). Refs #351.

**Numbering note.** `069` and `070` are not used on `main` or on an open branch when this was written.
`070` is the replication gate (PR #459, accepted). `068` (storage nodes for #58) is accepted.

## Context

ADR-060 accepted a queue as a replicated, signed, hash-chained log, and said the store is gated. Its
Context states: "a new storage mechanism... must not use PostgreSQL unless it is a new gate ADR."

What exists, read from `main` (afd39e5) and accepted ADRs:

- ADR-068 defines the Provider Agent's storage node for **immutable blobs**: a second listener, per-tenant
  quota, `RESOURCE_EXHAUSTED`, a temporary file then rename, and blobs as plain files under
  `<state_dir>/storage/blobs/<tenant_key>/<blob_id>`. Its transport (TLS 1.3, Ed25519 certificates, tenant
  identity) and its quota accounting carry over. Its file layout does not fit a log that grows and is read
  by position.
- ADR-067 defines caller authentication (signed requests with a nonce and expiry). Consumer leases use it.
- ADR-070 defines the quorum protocol across replicas (single writer per producer chain, write acknowledgement,
  hash-chain repair).
- `control-plane/internal/queueentry` (PR #457) defines the entry, its canonical bytes and the chain check.

## Decision

### 1. Storage engine: append-only segment files

- A queue node stores each `(queue_id, producer_key)` chain in **segment files**: `<state_dir>/queue/<queue_id>/<producer_key_hex>/<segment_no>.log`.
- A record is `be_u32(len) ++ canonical entry bytes ++ ciphertext ++ be_u32(crc32c of the record)`.
  The CRC detects torn writes. Integrity against tampering is the signature and the hash chain (ADR-060 §2),
  not the CRC.
- A segment holds at most 64 MiB or 100,000 records, whichever comes first. Sealed segments are never rewritten.
- A small index file per chain maps sequence to `(segment, offset)`. It is a cache, rebuilt by scanning the
  segments on start. The segments are the only source of truth.
- **Durability point:** an entry is acknowledged only after its record is `fdatasync`ed. This is the rule
  ADR-070 needs for `W` acknowledgements to mean something.
- Writes are serialized per `(queue_id, producer_key)` by the node. No cross-chain lock is needed.
- No database, no new engine dependency. The standard library file APIs are enough.

### 2. Caps and retention

- Retention: 14 days, the default and maximum of ADR-060 Q3. A sealed segment whose newest entry is older than
  the retention window is deleted whole. Expiry is per segment, never per record.
- Per-queue cap: 1 GiB in stage Q1. Per-tenant cap across queues: 4 GiB. Exceeding either returns
  `RESOURCE_EXHAUSTED` on append. Values are testnet defaults, not economic choices (ADR-060 Q11 stays open).
- Maximum entry size: 256 KiB, the same bound as the mailbox (`control-plane/internal/mailbox`
  `MaxEnvelopeBytes`), so a tenant reads the same limit on both.
- Quotas follow ADR-068 §2: the node subtracts unused queue quota from the capacity it advertises.

### 3. Leases and acknowledgements

- A receive creates a consumer lease entry. The lease is a signed record in the same chain format (a separate
  chain per consumer), not a row in a database.
- The visibility timeout is a finalized block deadline (ADR-060 §2). A node compares the deadline with the
  finalized block height it reads from the chain, through the Provider Agent's existing chain client. If the node
  is offline, leases simply stop advancing and nothing is lost.
- Acknowledgement is a signed consumer record. Dead-letter moves are signed records (ADR-060 §7).
- Receive, acknowledge and extend requests use ADR-067 request signing. No Control Plane credential is involved.

### 4. Deletion

- Deletion of a queue: stop accepting appends, drain until retention expires, then delete the segments. The
  ADR-060 erasure rule applies: destroying the consumer's HPKE key makes stored ciphertext unreadable (ADR-060 §10).
- Deletion is best effort and is not relied on for erasure.
- A queue owner's deletion is a signed record, so a replica can show it acted on it.

### 5. What a node restart loses

- **Nothing that was acknowledged.** An acknowledged entry was `fdatasync`ed before the ack. Restart rebuilds
  the index from the segments and resumes.
- **Unacknowledged appends in flight** may be lost. The producer saw no ack and retries. ADR-070's idempotency
  rule makes the retry safe: same content at the same sequence is a success, and a different one is a fork.
- **A torn final record** is detected by its CRC and truncated at start. Only the last record of the last segment
  can be torn, because the node serializes writes per chain.
- **Leases** persist as records, so a restart does not reset a lease. A lease that expired while the node was
  down becomes visible again when the node reads the chain height.

### 6. Reuse of ADR-068

Reused as written: the transport, the tenant identity, the quota and `RESOURCE_EXHAUSTED` model, the
advertised-capacity subtraction, and the rule that the storage listener is off by default.

Not reused: the blob format and `blob_id`, the rename-into-place write path (an append log needs `fdatasync` at the
record boundary, not a rename), and the chunk-level `get` (a queue reads by sequence).

The node is a new crate or a new mode in `agent-storage`. The ADR-068 `agent-storage` crate is not yet on `main`,
so this ADR does not depend on its code. It is a separate module. Whether it lives in that crate is open question 1.

## Options for the owner

1. **Append-only segment files, reusing ADR-068's transport and quota** (recommended). Smallest new mechanism,
   no new engine, and it matches how a queue is read. Costs writing and testing the segment format.
2. **Embedded key-value store** (for example `sled`, already in `agent-core`, or RocksDB). Less format code, but
   adds an engine whose crash and durability behaviour the project would have to verify, and it makes the
   on-disk format an engine's, not ours.
3. **Per-operator PostgreSQL table.** Rejected by ADR-060 and ADR-043: it reintroduces a central database for
   a queue. Listed for completeness.

## Tests required (before Stage Q1 ships)

- S1: an acknowledged entry survives a kill of the node process after the ack (fault-injected).
- S2: a torn final record is truncated at start and the chain before it is intact.
- S3: index rebuilt from segments equals the index before the restart.
- S4: a segment past its retention window is deleted whole, and nothing else is touched.
- S5: a per-queue or per-tenant cap refuses the append with `RESOURCE_EXHAUSTED` and writes nothing.
- S6: an entry larger than 256 KiB is refused before any write.
- S7: a lease does not reset across a restart and becomes visible at its block deadline.

## Consequences

- Stage Q1 (one node, one replica, labelled non-durable) can be built once this is accepted.
- The queue store becomes a second storage mechanism beside ADR-068's blobs. It shares the transport and quota
  code but not the file format.
- Durability for Stage Q2 comes from ADR-070's quorum, not from the local store alone.
