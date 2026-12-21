# ADR-073: Queue registry gate (on-chain commitment for queues)

## Status

Accepted 2026-12-21 by Florian, option 1 (minimal pallet, commitments only). It authorizes the runtime PR that follows, not a runtime change by itself. It is the gate that ADR-060 §5, §9 and Out of scope
name for any on-chain queue registry. It unblocks the separate dead-letter queue (ADR-060 amendment 1) and the
Stage Q3 pub/sub topics. Refs #351.

**Numbering note.** `072` is taken on `main` by the autoscaler policy ADR. `073` is the next free number on `main`
and on every open branch when this was written.

## Context

ADR-060 §5 allows exactly one on-chain item for a queue: a commitment,
`hash(queue_id || owner_account || replica_set_commitment || policy_hash)`, plus optional window Merkle roots.
Messages, subscriber endpoints and tenant identifiers never go on chain.

What exists, read from `main` (2894e2d or later):

- The Stage Q1 store (ADR-071, PR #467) is local and has no owner record. A queue is only a name today.
- The dead-letter marker (PR #472) is per consumer. A separate dead-letter queue needs a queue with its own id
  and an owner, which needs a registry.
- `pallet-provider-registry` stores providers' public keys and status, not queues. It is the source for replica keys
  (ADR-060 §5).
- Runtime changes need a spec-version bump, and a `transaction_version` bump when the call encoding changes
  (`#255` rules). The Go bridge (`registrar.go`, networkvalidator fake chain) must match.

## Decision

### 1. Options

1. **A minimal runtime pallet, `pallet-queue-registry`, storing commitments only.** One map: `queue_id_hash -> commitment`
   (32 bytes), with an owner account. Extrinsics: `register` (signed by the owner), `update_commitment` (owner only,
   bumps a version), `retire` (owner only). Origin checks on every extrinsic, no floats, bounded storage. Recommended.
2. **No chain registry. Ownership lives in the replica nodes, signed by the owner key.** No runtime change. It is
   weaker: a replica can report a queue owner that the chain never saw, and a dispute has no on-chain anchor.
3. **Reuse `pallet-provider-registry` by registering queues as provider-like records.** Rejected: it mixes two
   roles, and its status logic would apply to queues.

### 2. Recommended design (option 1)

- Storage: `Queues: map queue_id_hash -> { owner: AccountId, commitment: [u8; 32], version: u32, retired: bool }`.
  `queue_id_hash` is a hash, so the chain never sees a queue name.
- Bounds: one owner may hold at most `MaxQueuesPerOwner` queues (a constant to set in review; not a number this ADR fixes).
- Fees and deposits: none in this gate. ADR-059 and ADR-060 Q11 decide the economics, so `register` is free on
  the testnet and the deposit question is left open.
- No message, endpoint or tenant data is stored. The commitment is the only content, per ADR-060 §5.
- A queue node checks the commitment against the local queue record before it accepts an append (T13 in ADR-060).

### 3. Tests required before any runtime code

- R-Q1: `register` by a non-owner is refused; the owner can `update_commitment`, and the version increments.
- R-Q2: `retire` makes later `update_commitment` fail, and the commitment stays readable for audit.
- R-Q3: storage holds only the 32-byte commitment and the owner; a test asserts no queue name or endpoint is stored.
- R-Q4: a bounded-storage test refuses a registration past `MaxQueuesPerOwner`.
- R-Q5: the Go bridge's fake chain and `registrar.go` match the new call encoding (the spec and transaction version
  bumps listed in Context).
- K10 and K11 (ADR-060 §9): the kill-test rows still need a Control Plane-free test. The registry does not add a
  Control Plane dependency.

## Consequences

- With option 1 accepted, the separate dead-letter queue (ADR-060 amendment 1, option 2) becomes buildable, and a
  topic registry for Stage Q3 has a place to live.
- With option 2 accepted, the dead-letter queue waits, and the dispute story for queues stays off chain.
- No runtime change lands from this ADR alone. The runtime PR must follow acceptance and the `#255` version rules.
