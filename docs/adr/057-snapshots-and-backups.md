# ADR-057: Portable snapshots and backups of volumes across providers (EBS Snapshots and AWS Backup equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). This acceptance does not authorize implementation: every gate named in the Decision section still applies, including ADR-055 for the storage layer. Refs #349.

Issue #349 is a P4 roadmap item under #255. It asks for volume and VM snapshots encrypted with a tenant
key, stored in the decentralized object storage of #58, restorable on another provider, with
tenant-side backup schedules, retention and billing, and an on-chain commitment per snapshot. Its two
acceptance criteria are: (1) a volume backed up at provider A is restored at provider B with an identical
hash; (2) total loss of provider A loses only the writes made after the last snapshot.

This ADR is not a gate named in ADR-012 §6 or ADR-043 §5. It is the design that sits on top of the
gates it depends on (§Context, "Dependencies"). It does not lift any `AGENTS.md` prohibition itself.

**Numbering note.** `docs/adr/` on `main` ends at `051`. `052`–`056` exist only on open proposal branches
(ADR-055 on `claude/adr-055-object-and-block-storage`, not yet on `main`). This document takes `057` as the
number the request assigned. Open pull requests were not checked for competing numbers.

## Context

### Dependencies (read from their branches or from `main`)

| Dependency | Where | State | What this ADR takes from it |
|---|---|---|---|
| ADR-055 object and block storage (#58, #59) | `origin/claude/adr-055-object-and-block-storage`, `docs/adr/055-object-and-block-storage.md` | Proposed, not on `main` | Snapshot payloads are ciphertext chunks in the content-addressed class (§2); `r = 3`, `w = 2` (§5.2); the tenant signs the manifest pointer (§5.3); replicated volumes (§6). **Main dependency.** |
| ADR-034 cinder block storage | `docs/adr/034-cinder-block-storage.md` on `main` | Accepted, implemented | The volume being protected: a host-local Docker named volume bound to one provider (§1), with snapshots explicitly deferred (§8) |
| ADR-051 tenant secrets and key management | `docs/adr/051-tenant-secrets-and-key-management.md` on `main` | Proposed | Tenant secrets root (TSR), tenant secrets identity (TSI, composite), per-version random DEKs wrapped under TSR (§2). Snapshot keys come from this hierarchy. |
| ADR-050 post-quantum hybrid signatures | `docs/adr/050-post-quantum-hybrid-signatures.md` on `main` | Accepted | Composite Ed25519 + ML-DSA signatures; hybrid X-Wing for stored encryption |
| ADR-045 tenant identity and spec delivery | `docs/adr/045-tenant-identity-and-spec-delivery.md` on `main` | Accepted | Sealed envelopes to the provider's X25519 + ML-KEM key; mailboxes; salted `spec_hash` commitments |
| ADR-044 Agent chain access | `docs/adr/044-agent-chain-access-and-pull-dispatch.md` on `main` | Accepted | Agent reads finalized state; the Agent's own signed extrinsics are limited to the list in its §2 |

The number "ADR-018" in the issue text is not used. ADR-012 §6 assigns the storage gate to ADR-021 and
ADR-055 claims that gate for #58 and #59.

### Today's state, checked against source

**1. Volumes are host-local Docker named volumes, bound to one provider.**

- `provider-agent/crates/agent-executor/src/lib.rs:187` names the volume `openinfra-volume-{volume_id}`.
- `provider-agent/crates/agent-executor/src/lib.rs:665` is `ensure_volume` (`bollard` `create_volume`).
- `provider-agent/crates/agent-executor/src/lib.rs:707` is `remove_volume_securely`, which calls
  `overwrite_directory_contents` (`:749`) on the mountpoint, then removes the volume.
- `control-plane/internal/openstackapi/cinder/postgres.go:155` is `AttachVolume`. Its `UPDATE` sets
  `provider_id` at first attach and matches `provider_id IS NULL OR provider_id = $3`, so a volume never
  moves between providers.
- ADR-034 §1 states the same binding in prose.

**Consequence for this design.** A Docker named volume is a directory tree, not a block device. The
snapshot unit for host-local volumes is therefore a deterministic archive of the mountpoint (§3.1), not raw
blocks. Block-level snapshots become possible only with replicated volumes (ADR-055 §6, gates G4 and G5).

**2. The schema has no snapshot concept and no encryption.**

- `control-plane/migrations/000021_cinder_volumes.sql` has no snapshot table. Its `encrypted` column
  defaults to `false` (line 72), and the migration's own comment (lines 67–71) states encryption at rest
  is an MVP non-goal.
- The highest migration is `000024_event_log.sql`. The `SNAPSHOT` event name in
  `control-plane/internal/workloadapi/postgres.go:178` is ADR-039 §8's event-log checkpoint for workload
  state. It is not a volume snapshot.

**3. The proto contract has no snapshot RPC.**

- `protocol/proto/openinfra/agent/v1/agent.proto` has no snapshot, backup or restore rpc. The volume-related
  surface is `rpc DeleteVolume` (line 44), `DeployRequest.volumes` (line 135) and `message VolumeAttachment`
  (line 202). `DeleteVolumeRequest` is at line 363.
- A search of `protocol/`, `control-plane/`, `provider-agent/` and `blockchain/` for `snapshot` and `backup`
  finds only comments and ADR-039 event names. The one design statement is
  `control-plane/internal/openstackapi/cinder/cinder.go:14`, which lists snapshots as out of scope for
  ADR-034 §8.

**4. The Control Plane is in the volume's delete and attach path today.**

- `control-plane/internal/openstackapi/cinder/cinder.go:418` calls the Agent's `DeleteVolume` through
  `VolumeDeleteDispatcher` (`control-plane/internal/agentmanager/client.go:145`). The Control Plane's
  Postgres row is authoritative for host-local volume state (migration 000021 header).
- A snapshot that must work with the Control Plane down cannot depend on `cinder_volumes`. §5 uses the
  tenant's signed description of the volume instead.

**5. Encryption primitives that exist.**

- `control-plane/internal/hybridkem/` provides the X-Wing hybrid KEM (ADR-055 cites `Encapsulate` and `Seal`).
  Its Rust mirror is `provider-agent/crates/agent-chain/src/hybridkem.rs`.
- `control-plane/internal/eventlog/encryption.go:62` (`EncryptPayload`) is X25519-only. It must not be used
  for new stored encryption (ADR-050 §2, `AGENTS.md`).
- The Agent's local state is `sled` (`provider-agent/crates/agent-core/src/local_state.rs:315–323`). It
  stores operational state, never tenant values (ADR-051 P1, ADR-034 §3).

## Decision

### 1. The judging standard

Every choice is judged against the Control-Plane-kill test of ADR-043 §2 and against ADR-043 §1: a Portal
may never hold an origin, sign for a tenant, or be the sole source of a fact. **Snapshot create, restore and
retention must work with the Control Plane down.** This ADR adds no Control Plane authority, not even
transitionally. Where a row cannot pass on the current host-local volume model, this ADR says so in §8.

### 2. Placement and confidentiality (ADR-012 §3)

| Data | Class | Where |
|---|---|---|
| Snapshot payload chunks (ciphertext only) | content-addressed (ADR-055 §2) | Storage nodes, identity = SHA-256 of the ciphertext chunk |
| Manifest (ciphertext, encrypted to the tenant) | encrypted | Storage nodes, referenced by a tenant-signed pointer (ADR-055 §5.3) |
| Snapshot DEK (per snapshot) | secret | Only wrapped under the tenant's TSR; in the sealed order to the Agent for the duration of one operation |
| Commitment (salted hash) | on-chain | `pallet-*` extrinsic, gated (§9 stage 2) |
| Volume plaintext | tenant-private | Only at the tenant client and inside the Agent that hosts the volume |

- **Encryption.** Every snapshot payload is encrypted under a fresh random 256-bit DEK, generated by the
  tenant's client and sealed to the Agent in the order (§4.1). The Agent uses it with ChaCha20-Poly1305 per
  4 KiB block (§3.2). The DEK is wrapped to the tenant's TSR with HPKE in the X-Wing
  hybrid (X25519 + ML-KEM-768), info `openinfra-snapshot-wrap-v1\0 ‖ genesis ‖ snapshot_id` (ADR-051 §2
  pattern). X25519-only wrapping is forbidden (ADR-050 §2). No NIST curve is used (ADR-048).
- **No convergent encryption.** The DEK is random per snapshot, so two tenants (or two snapshots of one
  tenant) produce unrelated ciphertext digests. This is the ADR-055 §3 rule.
- **The one-way rule.** The chain holds only a salted commitment and the tenant account, sequence number and
  commitment fields of §4.3. No volume name, size, block count, digest list, key or plaintext goes on chain
  (ADR-012 §3). The salt makes the commitment hiding (ADR-045 §2 pattern), so a low-entropy volume cannot be
  guessed by hashing candidates.
- **Honest limit.** Provider A, which hosts the workload, sees the plaintext while the volume is mounted and
  while the archive is produced. Snapshot encryption protects the payload at rest, at storage nodes and at
  the restore destination, not from the source provider. This is the same residual as ADR-045's "spec
  confidentiality from the chosen provider" row.

### 3. The snapshot format (portable across providers)

Portability means a snapshot taken on provider A can be verified and restored by any provider that
implements this format, with no state from A. Three objects make up the format.

#### 3.1 The serialization (what is hashed)

The serialization is a deterministic archive stream of the volume's mountpoint, named `ARCHIVE_V1`:

- Entries sorted by byte-wise path. Owner and group as numeric IDs. Mode, size, and mtime (seconds) recorded.
  Access times and inode numbers are not recorded.
- Regular files and directories are included. Symbolic links are recorded as link text and must not resolve
  outside the volume. **Hard links, device nodes, FIFOs and sockets make the snapshot fail closed** in v1
  (refused with an explicit error, never silently flattened).
- Sparse files are materialized: holes become zero bytes, so the stream does not depend on the host filesystem.
- Extended attributes are out of v1 scope. A volume that uses them fails closed.
- The stream is cut into 4 KiB blocks (the ADR-055 §6.1 block size). The last block is zero-padded and the
  logical stream length is recorded in the manifest.

**Why this matters for the acceptance criterion.** Restore on provider B extracts the stream, then re-archives
the restored volume with the same rules. The hash comparison is valid only if both providers produce the
same stream for the same tree. The `ARCHIVE_V1` rules make that a testable property (§7, test 1).

#### 3.2 The content hash and the block encryption

- **Leaf:** `leaf_i = SHA-256("openinfra-snapshot-leaf-v1\0" ‖ u64_le(i) ‖ block_i)`.
- **Node:** `node = SHA-256("openinfra-snapshot-node-v1\0" ‖ left ‖ right)`. An odd node is promoted unchanged.
- **Content root:** `content_root = SHA-256("openinfra-snapshot-root-v1\0" ‖ tree_root ‖ u64_le(stream_len))`.
  This is the "hash" of acceptance criterion 1. It is computed over plaintext, so it is never published in the
  clear; it is carried only in the manifest.
- **Block encryption:** ChaCha20-Poly1305 under the snapshot DEK. The nonce is `u64_le(block_index)` padded
  to 96 bits. This is safe only because the DEK is used once (one snapshot, one key). The AAD is
  `"openinfra-snapshot-block-v1\0" ‖ snapshot_id ‖ u64_le(block_index)`, so a block cannot move to another
  position or snapshot.
- **Chunks:** 256 blocks (1 MiB) per chunk for storage. The ciphertext digest of each chunk is SHA-256 over
  its ciphertext. This digest is the content address used by ADR-055 storage nodes.

#### 3.3 The manifest and its integrity check

The manifest is a protobuf message (`SnapshotManifestV1`). Its shape is fixed here, and the byte encoding is
the exact protobuf encoding the tenant produced, so no canonical encoding is needed (the ADR-045 §2
convention). The implementing change adds the message under `protocol/proto/` with full consumer analysis
(ADR-055 G8).

| Field | Meaning |
|---|---|
| `format_version` | `1`. Verifiers refuse any other value. |
| `snapshot_id` | 32 random bytes, unique per snapshot |
| `chain_genesis` | The genesis hash, which binds the snapshot to one chain |
| `tenant_key_id` | `blake2_256` of the tenant's TSI composite public key (ADR-050 §1 short id) |
| `tenant_tsi_public_key` | The composite public key. Its `blake2_256` must equal `tenant_key_id`. |
| `serialization` | `ARCHIVE_V1` or `BLOCK_V1` (the latter reserved for ADR-055 replicated volumes) |
| `stream_len`, `block_size` | The logical length of the serialized stream; 4096 |
| `content_root` | §3.2 |
| `chunks[]` | For each chunk: `index`, `ciphertext_digest`, `ciphertext_len` |
| `parent_snapshot_id` | Empty in v1. Reserved for incremental snapshots (open question 5). |
| `salt` | 32 random bytes, used only for the commitment (§4.3) |
| `created_at_block` | The finalized block height the tenant observed when it sealed the snapshot. Informational, not an ordering key. |
| `consistency` | `CRASH_CONSISTENT` or `QUIESCED` (§6) |

**Signature.** The tenant signs the manifest with its TSI composite key (ADR-051 §2; ADR-050 §1):

```
signed_message = SHA-256("openinfra-snapshot-sig-v1\0" ‖ chain_genesis ‖ snapshot_id ‖ manifest_hash)
manifest_hash  = SHA-256(manifest_bytes)
signature      = Ed25519(signed_message) ‖ ML-DSA-65(composite_domain ‖ signed_message)
```

The Ed25519 component is the classical half. The ML-DSA-65 component is added because the TSI is a long-lived
key, and a manifest is evidence that must stay unforgeable for the whole retention period (ADR-050 §1). A
signature is valid **only if both components verify**. A stripped or Ed25519-only signature is refused. No
Ed25519-only snapshot manifest ever ships (ADR-051 §7 stage 2 rule, applied from stage 1 of this ADR).

**Verification by any provider, in this order:**

1. Decode, check `format_version`, `serialization` and the `block_size`.
2. Check `blake2_256(tenant_tsi_public_key) == tenant_key_id`.
3. Verify the composite signature over `signed_message`.
4. Recompute the salted commitment (§4.3) and compare it with the finalized on-chain commitment. A mismatch
   is a refusal.
5. Fetch each chunk by `ciphertext_digest`. Reject any chunk whose digest differs (an explicit error, never a
   substitute, ADR-055 §5.4).
6. Decrypt each block, verifying the AEAD tag and AAD. Recompute the tree and compare `content_root`.

Steps 1–6 run before the restored volume is marked ready.

### 4. Create, commit, and retention

#### 4.1 Create (tenant-signed, no Control Plane)

1. The tenant's client builds a `SnapshotOrder` (`snapshot_id`, target lease, consistency mode, the sealed
   DEK wrapper for the Agent). It signs the order with its TSI composite key.
2. The order reaches the Agent through the lease's mailbox locators (ADR-045 §4), the same channel used by
   ADR-051 §4's `SecretUpdate`. A mailbox never sees the plaintext and cannot alter the order.
3. The Agent verifies the order's signature and its `(snapshot_id, sequence)` against replay (ADR-012 §4).
   It then streams the `ARCHIVE_V1` stream through the encryptor into storage (§3). The archive is never written
   to a plaintext file, to `sled`, or to any log.
4. The Agent uploads chunks to storage nodes under ADR-055 §5.2 (`w = 2` acknowledgements). It then returns
   the **unsigned** manifest and chunk list to the tenant's client, through the mailbox return path and not
   through the Control Plane. The Agent never holds a TSI signing key. The tenant's client checks the chunk
   digests against storage, decrypts every chunk and recomputes the root under §3.3 steps 5–6 (a sample would not
   prove the root, Amendment 8), then signs the manifest with its TSI (§3.3). Only the tenant's signature makes a snapshot valid, so the Agent cannot publish a manifest
   on the tenant's behalf.
5. The tenant's client commits the signed manifest (§4.3). It then reports the snapshot as `PENDING_FINALITY`
   until the commitment is finalized.

**The snapshot is reported complete only after the commitment is finalized** (the RUNNING rule of ADR-012 §4).
Before finality the client reports `PENDING_FINALITY`, never `COMPLETE`.

#### 4.2 Retention and deletion

- Retention is the tenant's policy. It runs in the tenant's client, which holds the order and the manifests.
- **Deletion is key destruction.** The tenant destroys the DEK's TSR wrapper (ADR-051 §5). The ciphertext
  remains at storage nodes, and this residual is documented to the tenant before first use (ADR-055 §5.5).
- The on-chain commitment cannot be deleted (ADR-012 §3). It holds no tenant data, so this is compliant.
- **Erasure is best effort at the file level.** Overwriting a wrapper file does not guarantee that the old
  bytes are gone on copy-on-write or journaling file systems. What holds is that the wrapper can no longer
  be opened by anyone who holds the root, and that the tenant's client refuses a wrapper with loose permissions
  (group or other read or write). It is not a guarantee against forensic recovery from the disk.
- **Backups of the vault directory are part of the erasure.** A backup or copy of the vault holds the same
  wrappers, so destroying the live wrapper does not destroy a copy. Erasure reports list vault backups as not
  confirmed (`NotConfirmed`), and the tenant must destroy them by hand. Operators are told not to back up the
  vault directory without the same key-destruction rule applied to the copy.

#### 4.3 The commitment (on chain, gated)

```
commitment = SHA-256("openinfra-snapshot-commit-v1\0" ‖ chain_genesis ‖ salt ‖ manifest_bytes)
```

The commitment is written by a **tenant-signed** extrinsic (`commit_snapshot(tenant_account, sequence,
commitment)`). The Agent does not sign it, so this ADR adds no Agent-signed extrinsic beyond ADR-044 §2.
The tenant's wallet key signs the extrinsic, which is classical until ADR-050 stage 2. The commitment itself is
a SHA-256 hash, and the manifest carries its own composite signature, so the integrity of the snapshot does
not depend on the extrinsic signature.

The new pallet storage and extrinsic are a runtime change. They fall under ADR-055 G1 and need the ADR-046
deposit model. This ADR does not design the pallet.

#### 4.4 Scheduled policies

Schedules run in the tenant's client, which signs each order when it fires. A Portal may run a scheduler only
by holding pre-signed orders, which is an opt-in delegation with bounded validity (open question 8). A Portal
must never sign an order for a tenant without that opt-in.

### 5. Restore (cross-provider)

Restore is a new volume, not an overwrite of an old one.

1. The tenant selects a snapshot explicitly by `snapshot_id`. A Portal may not pick "latest" silently. The
   sequence of the tenant's commitments is checked against the finalized chain (ADR-055 §5.3 pattern).
2. The tenant schedules a workload with a volume-from-snapshot reference, through the normal tenant-signed
   `schedule_workload` (ADR-045, ADR-038). The destination provider B is chosen by pallet-scheduling, or
   constrained by the tenant to a provider other than A (open question 3).
3. The restore order is sealed to B's provider encryption key (ADR-045 §3 envelope, hybrid per ADR-050 §2).
   It carries the manifest, the snapshot DEK, and the tenant's TSI public key. It is delivered through the
   lease's mailbox, as in §4.1.
4. B verifies per §3.3 and refuses on any failure. It fetches chunks, decrypts, extracts the stream into a new
   named volume (`openinfra-volume-{new_id}`, `agent-executor:187`), then re-archives it under `ARCHIVE_V1` and
   recomputes `content_root`.
5. **The restore reports success only if the recomputed `content_root` equals the manifest's.** On mismatch B
   reports an explicit failure and leaves the volume unmarked. It never reports `RUNNING` for the workload
   before this check (`AGENTS.md`).

The restored volume is a new volume on B. It is not added to `cinder_volumes` in v1 (open question 9).

### 6. Consistency

- **Default: `CRASH_CONSISTENT`.** The archive is one moment: for a volume in use, every container that mounts it
  is paused, the file system is flushed, the volume is read, and the containers resume (Amendment 6). The manifest
  records that, and the tenant client shows it. This sentence replaces the earlier wording, which did not give one moment.
- **`QUIESCED`** pauses the container for the archive pass. It is optional and is a separate rollout step
  (§9 stage 3). The Docker pause path must not weaken the container baseline (`cap_drop: ALL`,
  `no-new-privileges`, AGENTS.md).
- Application-consistent snapshots (database flush hooks) are out of scope.

### 7. Failure rules (explicit errors, ADR-012 §4)

- Fewer than `w` storage acknowledgements is an explicit error. Nothing is committed.
- A chunk whose digest does not match is an error, not a silent substitute.
- A restore whose recomputed `content_root` does not match is a failure. The volume is not marked ready.
- Unsupported volume features (hard links, device nodes, FIFOs, sockets, extended attributes) fail the
  snapshot closed with a named error.
- A snapshot of a volume whose provider has no active lease is refused. Its bytes are at provider A, and no
  one can make progress without a lease.

### 8. Scope of v1 and what it covers in the kill test

v1 covers **host-local Docker named volumes** (ADR-034) with `ARCHIVE_V1`. It does not cover replicated
volumes, VMs, incremental snapshots, or retention enforced by validators.

| Row (ADR-043 §2) | v1 requirement | Status on paper |
|---|---|---|
| K1 provider join | Unchanged. A storage node is not created here. | Not affected |
| K2 tenant submission | Tenant signs orders, commitments and restore requests without a Portal | Passes on paper |
| K3 scheduling | Restore is placed by `pallet-scheduling` (ADR-038) | Passes on paper, with ADR-038 |
| K4 deployment | Agent acts on the tenant's sealed order, not on a Control Plane push | Passes on paper, with ADR-044 pull |
| K5 running and stop | Tenant cancels or deletes its own snapshots by key destruction (§4.2) | Passes on paper |
| K6 availability and rewards | Storage possession challenges (ADR-055 G2) | Depends on ADR-055 G2 |
| K7 settlement | Snapshot storage fees from escrow (ADR-055 G7, ADR-029) | Depends on ADR-055 G7 |
| K8 private networking | Not needed: restore uses mailboxes | Not applicable |
| K9 observation | Any party with the chain and the tenant's manifests can reconstruct the snapshot list | Passes on paper |

**Limit, stated honestly.** The **source volume** is still a host-local volume whose existence record lives in
`cinder_volumes`. The snapshot path does not write that table and does not need it. But the volume's own
lifecycle (create, attach, delete) is Control-Plane-dependent today (ADR-034, ADR-055 §8). A host-local
volume is therefore not counted as passing K9 for its own state. Snapshot and restore work with the Control
Plane down **for a volume the tenant and the Agent know about**, which is the case the issue's criteria
describe.

### 9. Staged rollout and rollback (ADR-012 §7)

| Stage | Scope | Gate | Rollback |
|---|---|---|---|
| 0 | This ADR, accepted. No code. | Owner acceptance; ADR-055 and ADR-051 accepted | n/a |
| 1 | Local snapshots: `ARCHIVE_V1`, encrypted to the tenant, uploaded to ADR-055 storage with `w = 2`, manifest signed (composite). Restore on the **same** provider with the `content_root` check. No on-chain commitment. | ADR-055 storage slice; ADR-050 stage 0 (hybrid KEM) and stage 1 (composite signatures); ADR-051 stage 1 (TSR and TSI) | Disable new orders. Existing snapshots stay readable; no data is deleted. |
| 2 | On-chain commitment (§4.3) and tenant-side schedules (§4.4) | ADR-055 G1 (runtime change), ADR-046 deposit model | Stop submitting commitments. Uncommitted snapshots stay valid off chain but are not finalized. |
| 3 | Cross-provider restore (§5), the issue's criterion 1 and 2 tests, and `QUIESCED` consistency (§6) | ADR-044 pull dispatch, ADR-045 sealed spec delivery, ADR-038 scheduling | Refuse cross-provider restores. Same-provider restore keeps working. |
| 4 | Retention enforcement tooling and the restore-test control (open question 10). Incremental snapshots and replicated-volume snapshots need their own ADRs (see Out of scope). | Owner decision for each; ADR-055 G4 and G5 for replicated volumes | Disable the tooling. Snapshots already taken are unchanged. |

Each stage keeps its predecessor operable for one release. A stage that cannot roll back has not met its exit
criteria (ADR-012 §7). **No stage deletes a snapshot.** Deletion is only a tenant key-destruction act (§4.2).

## Threat model

New exposure beyond ADR-012 §2, ADR-043 and ADR-055:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Provider A is lost entirely | Writes after the last snapshot are lost (issue criterion 2) | Snapshots durable at storage nodes (`r = 3`, `w = 2`, ADR-055 §5.2). The loss is bounded by the snapshot interval, which the tenant sets (open question 4). |
| Source provider A produces a self-consistent but false snapshot | Restored data differs from what the workload wrote | Not preventable by this ADR. Detected only if the stored bytes disagree with the committed root (§5, step 5). Periodic restore tests to a third provider, compared with the workload's own checksums, are the recommended control (open question 10). |
| Storage node serves altered ciphertext | Corrupted restore | Chunk digest check and AEAD tag (§3.2, §3.3 step 5). Explicit error. |
| Storage node withholds chunks | Restore unavailable | Explicit error; other replicas (`r`); possession challenges (ADR-055 G2) |
| Portal or mailbox substitutes a manifest | Wrong data restored | Composite signature by the tenant and the salted commitment (§3.3 steps 3–4) |
| Portal serves an older snapshot as "latest" | Stale restore | Restore requires an explicit `snapshot_id`; sequence check against finality (§5, step 1) |
| Replayed order or restore order | Duplicate or unintended operation | `(snapshot_id, sequence)` replay check (ADR-012 §4), and the envelope `info` binds genesis and snapshot (§2) |
| Plaintext left on disk at A | Confidentiality loss | Streamed archive, no temp file, no `sled` value, no log. Byte-scan test (test 10). |
| Provider B or A keeps the plaintext after restore | Confidentiality loss against the hosting provider | Same residual as ADR-045 (the provider runs the workload). Closed only by Stage 4 TEE work (ADR-012 §2). |
| Harvest-now, decrypt-later | Stored snapshot ciphertext is read later | Hybrid X-Wing wrap of the DEK; no X25519-only wrap (ADR-050 §2) |
| Long-lived forgery of the manifest | Forged evidence of a snapshot | Composite ML-DSA-65 component (§3.3) |
| Cross-tenant correlation | Linking tenants by identical content | Random DEK per snapshot; no convergent encryption (§2) |
| Size and timing leakage | Volume size visible to storage nodes | Chunk and block counts are visible. Padding is open (open question 11). Named residual. |
| Tenant key loss | Snapshots unreadable | Unrecoverable by design (ADR-012 §4). Documented to the tenant. |
| Erasure residual | Ciphertext kept after DEK destruction | Key destruction is the erasure (§4.2). Residual documented (ADR-055 §5.5). |
| Order spam | Storage and fee exhaustion | Per-tenant bound on pending orders (ADR-046 §4 pattern) and deposits (ADR-046 §3) |
| Same operator runs A and B | Replica independence is illusory for the restore | Accepted gap (ADR-012 §2). The tenant-held manifest still detects altered bytes. |
| Source provider stops after the commitment but before upload | Commitment without data | The client refuses to mark `COMPLETE` until `w` acknowledgements exist. The commitment is only made after step 4 of §4.1. |

## Tests required

A future implementation must pass the following before any stage exit. Each name is a requirement.

**Format and portability (issue criterion 1).**

1. `archive_v1_determinism`: the same tree produces the same stream on two different hosts.
2. `cross_provider_identical_hash`: a volume backed up at A is restored at B. The re-archived `content_root`
   at B equals the manifest's `content_root` at A.
3. `restore_hash_mismatch_is_failure`: a manifest whose root does not match the stored bytes makes B report a
   failure, and the volume is not marked ready.
4. `unsupported_entries_fail_closed`: a hard link, device node, FIFO, socket, or extended attribute makes the
   snapshot fail with a named error.

**Availability (issue criterion 2).**

5. `source_loss_bounded_by_interval`: snapshot N is taken, writes W are made, then provider A is destroyed.
   Restoring N at B contains every write made before N and none made after.

**Integrity and authenticity.**

6. `manifest_tamper_refused`: a flipped byte in the manifest is refused at step 3.
7. `composite_requires_both_components`: an Ed25519-only signature, and an ML-DSA-only signature, are each
   refused.
8. `commitment_mismatch_refused`: a finalized commitment that does not match the salted hash refuses the restore.
9. `chunk_digest_mismatch_explicit_error`: a storage node serving altered ciphertext returns an explicit error,
   never a substituted chunk.
10. `no_plaintext_on_disk`: during create and restore, a byte scan of the Agent's state directory, `sled`,
    logs and temp files finds no volume plaintext.
11. `chunk_swap_refused`: a chunk moved to another index, or from another snapshot, fails AEAD (AAD check).

**Confidentiality and cryptography.**

12. `no_convergent_encryption`: two tenants with identical content, and two snapshots of one tenant, produce
    unrelated ciphertext digests.
13. `hybrid_wrap_rejects_tampered_share`: altering the X25519 or the ML-KEM-768 share makes unwrap fail
    (ADR-050 test 3 pattern).
14. `no_x25519_only_stored_encryption`: a test enumerates stored-encryption constructors, and rejects
    `eventlog.EncryptPayload` for this path.
15. `no_nist_curve`: no P-256, P-384 or P-521 use in the snapshot path (ADR-048).
16. `erasure_by_key_destruction`: after the TSR wrapper is destroyed, restore fails with an explicit error.

**Protocol and replay.**

17. `replayed_order_rejected`: an order replayed after its sequence was used is refused.
18. `latest_not_silent`: a Portal serving an older pointer as "latest" is refused by the sequence check.
19. `complete_only_after_finality`: a snapshot not yet finalized reports `PENDING_FINALITY`, never `COMPLETE`.

**Control Plane down (ADR-043 K9 and §8).**

20. `control_plane_down`: with the Control Plane process stopped, create, restore (same and cross provider),
    list, and delete all work through the mailbox and the chain.

**Operational.**

21. `bounded_pending_orders`: a tenant over its pending-order bound is refused (ADR-046 §4).
22. `host_local_volumes_unchanged`: the ADR-034 tests pass unmodified, and the snapshot path writes no
    `cinder_volumes` row.
23. `container_baseline_intact`: `cap_drop: ALL` and `no-new-privileges` remain set for the restored workload.
    Extraction runs inside the Agent with no added capability.
24. `no_database_added`: no new database engine or catalogue service is introduced (ADR-024, ADR-039 rules).
25. `tenant_key_is_composite`: the TSI used for manifest signatures is the composite key of ADR-050 §1.

## Out of scope

- Any implementation, code, proto file, migration, pallet, or compose change. This ADR is documentation only.
- **Any new storage layer or database** (a snapshot catalogue, a backup index, a Portal database). Each needs
  its own accepted ADR under ADR-012 §6 before it is built. This ADR adds none.
- The object storage mechanics (ADR-055), the key hierarchy (ADR-051), and the signature migration (ADR-050).
  This ADR consumes them and does not restate them.
- Replicated volume snapshots (ADR-055 §6, gates G4 and G5).
- VM snapshots. ADR-034 §5 keeps VM boot disks as a separate mechanism, and the VM backend is ADR-033.
- Incremental snapshots and block deduplication (open question 5).
- Application-consistent snapshots, live migration (#62), and cross-project sharing of snapshots.
- Validator-enforced retention, pricing, the payment asset, and the fee model (ADR-046, ADR-055 G7).
- Changes to `cinder_volumes` or to the Control Plane's Cinder API (ADR-034, ADR-031).
- Erasure of ciphertext already held by storage nodes (ADR-037 §7, ADR-055 §5.5 residual).

## Consequences

- The volume snapshot path depends on ADR-055 for storage, on ADR-051 for keys, on ADR-050 for composite
  signatures, and on ADR-045 and ADR-044 for delivery and chain reads. **Nothing in this ADR can be implemented
  before those are accepted.** ADR-055 is the most consequential dependency. It is still Proposed.
- A new **tenant-side** backup client becomes the owner of schedules, retention and manifests. It holds keys,
  which fits the non-custodial model (ADR-043 §8).
- The host-local format, `ARCHIVE_V1`, is a deliberate limit. It keeps the hash meaningful across providers and
  rejects inputs it cannot reproduce, which is the explicit-error rule applied to data.
- Restores create new volumes. There is no in-place rollback of a live volume in v1. That keeps every restore
  verifiable and every old snapshot intact.
- Snapshot payloads add ciphertext cost at `r = 3`, multiplying storage cost by the replication factor
  (ADR-012 §7). Classes stay off chain by default; the on-chain commitment is the only new chain write.
- Snapshots of a host-local volume cannot make it CP-independent. That is stated in §8, not hidden.

## Decisions (accepted 2026-12-18)

- Q1 (retention): tenant-defined, enforced by key destruction, with no protocol minimum or maximum. The client offers defaults of 7 daily, 4 weekly and 12 monthly. Reason: retention belongs to the tenant.
- Q5 (incremental snapshots): deferred. v1 is full snapshots only. Reason: block-level incremental needs deterministic encryption, which leaks block equality.
- Q6 (consistency default): `CRASH_CONSISTENT` by default, with `QUIESCED` as an opt-in. The tenant sees which one a snapshot used. Reason: no workload pause by default.
- Q9 (restored volumes in the Cinder API): not registered in `cinder_volumes` in v1. Reason: registration through the Control Plane would add a writer.
- Provider plaintext visibility: the provider can see the plaintext of snapshot data during the lease until Stage 4 TEE work (ADR-022, #60). Accepted, and to be stated in user-facing documentation. Reason: no current design can prevent it.

## Open questions for the accepting reviewer

Each product or economic choice has a recommendation.

2. **Pricing.** Recommendation: per GB-month of stored ciphertext after the replication factor, plus a small
   per-snapshot deposit under ADR-046 §3. No number is chosen here (ADR-055 G7).
3. **Cross-provider placement.** Recommendation: the tenant chooses a constraint (a provider other than the
   source, a minimum availability zone) and `pallet-scheduling` enforces it. No Control Plane chooses the
   destination.
4. **Snapshot interval and RPO.** Recommendation: the tenant sets the interval. The protocol states the RPO as
   the interval, with no default number, and the owner may set a minimum interval to bound cost.
7. **Detached volumes.** Recommendation: refuse a snapshot of a volume whose provider has no active lease
   in v1. Its bytes are at a provider that can no longer act on the order.
8. **Scheduled orders while the tenant is offline.** Recommendation: none in v1. Schedules run in the tenant's
   client. A Portal scheduler, if ever offered, uses pre-signed orders with a bounded window and an explicit
   opt-in, and is labelled custodial in its API (ADR-045 §1 pattern).
10. **Verification of a provider's snapshot truth.** Recommendation: periodic restore tests to a third provider,
    compared with the workload's own checksums, performed by the tenant. This is a process control, not a
    cryptographic guarantee.
11. **Size padding.** Recommendation: pad the stream to the next power of two in chunks, to hide the exact size
    from storage nodes. The cost is storage overhead, which the owner should accept or refuse.
12. **Hash for the content root.** Recommendation: SHA-256, to match ADR-045 and ADR-055. BLAKE3 would be faster
    but adds a new primitive to the stored-data path.
13. **Replicated-volume snapshots.** Recommendation: a separate follow-up once ADR-055 G4 and G5 are accepted,
    with `serialization = BLOCK_V1`. Cross-serialization restore (archive to block or back) is refused in v1.

## Verification

Read in full for this document: `AGENTS.md`; `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`
(§3 classification, §4 guarantees, §6 gates, §7 rollback); `docs/adr/043-control-plane-optional-end-state.md`
(§1 Portal vocabulary, §2 kill test K1–K9, §3 role table, §8 bounds); `docs/adr/045-tenant-identity-and-spec-delivery.md`
(§§1–4, §6); `docs/adr/050-post-quantum-hybrid-signatures.md` (§§1–3, §7); `docs/adr/051-tenant-secrets-and-key-management.md`
(§§1–5, §7); `docs/adr/048-no-nist-p256.md` (status and scope); `docs/adr/034-cinder-block-storage.md` (§§1, 3, 5,
6, 8); `docs/adr/055-object-and-block-storage.md` from `origin/claude/adr-055-object-and-block-storage` (§§2–6, §8,
§5.3 tenant-signed pointer, §5.4 gateway trust, §6.1 block size); read in part: ADR-046 and ADR-044 headings only.

Checked against source on `origin/main` at `d194556`:

- `provider-agent/crates/agent-executor/src/lib.rs:187` (volume name), `:665` (`ensure_volume`), `:707`
  (`remove_volume_securely`), `:749` (`overwrite_directory_contents`).
- `control-plane/internal/openstackapi/cinder/postgres.go:155` (`AttachVolume`).
- `control-plane/migrations/000021_cinder_volumes.sql` lines 1–8, 67–72 (`encrypted boolean NOT NULL DEFAULT false`).
- `control-plane/migrations/000024_event_log.sql` exists as the highest migration.
- `control-plane/internal/openstackapi/cinder/cinder.go:14` (snapshots out of scope), `:418` (`DeleteVolume` dispatch).
- `control-plane/internal/agentmanager/client.go:145` (`DeleteVolume`).
- `protocol/proto/openinfra/agent/v1/agent.proto:44` (`rpc DeleteVolume`), `:82` (`DeployRequest`), `:135`
  (`volumes`), `:202` (`VolumeAttachment`), `:363` (`DeleteVolumeRequest`). No snapshot rpc.
- `control-plane/internal/workloadapi/postgres.go:178` (ADR-039 `SNAPSHOT` event, not a volume snapshot).
- `provider-agent/crates/agent-core/src/local_state.rs:315–323` (`sled` database).
- `control-plane/internal/hybridkem/` and `control-plane/internal/eventlog/encryption.go:62`.

**Not verified.** (a) Whether the ADR-055 branch has an open pull request; the GitHub GraphQL call was refused
from this session, and the REST route was not tried for this check. (b) Whether `docker pause` is reachable
through the existing `docker-socket-proxy` allow-list (ADR-034 security notes), needed for `QUIESCED`.
(c) The exact deterministic archive behaviour of the Rust and Go tar libraries on the target providers. (d) The
first Go release with `crypto/mldsa` (ADR-050 §Context, unconfirmed there). (e) The exact ADR-055 open questions
3–10, which were read only in part. No code was built or run. This ADR changes documentation only.

## Amendment 1 (Accepted): exact byte layout, reader rules and the sealed format

Status: Accepted by the repository owner on 2026-12-21, with every extended attribute refused in v1 (open decision R3 on namespaces stays open). It is written so that a second implementation (the Rust Agent, another provider) reproduces the same bytes. Implemented in `control-plane/pkg/tenantsnapshot` (#349: format in PR #497, manifest signature in PR #498). §3.1 and §3.2 give the rules; this amendment gives the bytes and the reader's obligations. The body formula of §3.3 is superseded by D below.

All integers are little-endian unless marked big-endian. `‖` is concatenation.

**A. ARCHIVE_V1 record stream (§3.1).**

```
stream := root-record ‖ record* ‖ end
root-record := record with path "."  (kind 2, dataLen 0); always the first record
record := u16 pathLen | path[pathLen] | u8 kind | u32 mode | u32 uid | u32 gid | i64 mtime | u64 dataLen | data[dataLen]
end    := u16 0                      (the stream ends here; no byte may follow)
```

Writer and reader rules (a reader refuses any stream that breaks one):

- `path` of the root is `.`. Other paths: UTF-8, no NUL byte, no `\`, not starting with `/`, every segment non-empty and not `.` or `..`; pathLen ≤ 4096.
- Paths after the root are strictly increasing in byte order, with no duplicates.
- The parent of every record is an earlier record of kind 2 (directory). The root is the parent of top-level records.
- `kind` is 1 (regular file, `data` = content), 2 (directory, `dataLen` 0), or 3 (symbolic link, `data` = link text, 1 to 4096 bytes, not absolute, not escaping the volume by lexical join). Any other value is refused.
- `mode` is within `0o7777` (permission bits and setuid, setgid, sticky).
- A stream ends at the end record: no byte may follow it, and a stream is never empty, since the root record is always present.
- Link rule, as an algorithm: the link text is non-empty, at most 4096 bytes, valid UTF-8, with no NUL byte and no leading `/`. Let `segments` start as the segments of the directory part of the record path (empty for a top-level record). For each segment of the link text: an empty or `.` segment is skipped; `..` pops the last element of `segments` and is refused if none is left; any other segment is pushed. The link is inside the volume exactly when this succeeds.
- Refused on the writer side, with no partial output: hard links, devices, FIFOs, sockets, and any extended attribute. Extended attributes are detected by `llistxattr` on the tenant side.
- **Open decision for the owner (R3):** v1 refuses an entry with an extended attribute in any namespace. On SELinux hosts every file carries `security.selinux`, so every snapshot of such a host would be refused. Choose which namespaces are host-managed and ignored (for example `security.selinux`), and the rule for them, before the first real volume is snapshotted. Until then the refusal stands, so the failure is closed.
- Limits: `dataLen` ≤ 2^40 bytes per record.

Known gap: names that are valid on Linux but not UTF-8 are refused, so a snapshot of such a volume fails closed. Names containing `\` are refused for the same reason (a Windows-side extractor could misread them).

**B. Blocks and hashes (§3.2).** Unchanged. The stream is cut into 4096-byte blocks, the last zero-padded; `stream_len` is the unpadded length.

```
leaf_i       := SHA-256("openinfra-snapshot-leaf-v1\0" ‖ u64_le(i) ‖ block_i)
node         := SHA-256("openinfra-snapshot-node-v1\0" ‖ left ‖ right)     (odd node promoted unchanged)
content_root := SHA-256("openinfra-snapshot-root-v1\0" ‖ tree_root ‖ u64_le(stream_len))
```

A reader refuses a non-zero byte in the padding of the last block.

**C. Block keys, nonces and chunks (§3.2, changed).**

- Each pass has a fresh `pass_salt` (32 random bytes), stored in the manifest as the field `pass_salt`. It is distinct from the commitment `salt` of §4.3.
- The block key is derived per pass:

```
block_key := HKDF-SHA256(ikm = DEK, salt = pass_salt, info = "openinfra-snapshot-block-key-v1\0" ‖ snapshot_id[32], L = 32)
```

- A sealer is single-use: one DEK and one snapshot ID encrypt one pass. A retry is a new order with a new DEK and snapshot ID. The opening side has its own type and cannot seal.
- Each block is sealed with ChaCha20-Poly1305 under `block_key`:

```
nonce_i  := u64_le(i) ‖ 0x00000000       (12 bytes; i is the global block index, from 0)
aad_i    := "openinfra-snapshot-block-v1\0" ‖ snapshot_id[32] ‖ u64_le(i)
sealed_i := AEAD_Seal(block_key, nonce_i, block_i, aad_i)      (4096 + 16 bytes)
```

- Chunks: every chunk holds exactly 256 consecutive sealed blocks, except the last, which holds the rest. Its `ciphertext_len` is `blocks × 4112`. Its `ciphertext_digest` is SHA-256 of the chunk ciphertext. A reader checks the length of every chunk against this cut before it decrypts anything, and refuses a manifest that cuts differently.
- Bounds: `1 ≤ stream_len ≤ 2^40`. A reader refuses other values before any count is computed.

**D. Manifest signature (§3.3, changed).** The manifest bytes are the encoded manifest as stored. Its encoding is fixed by Amendment 2 (closes ADR-055 G8 for snapshots).

```
manifest_hash  := SHA-256(manifest_bytes)
signed_message := SHA-256("openinfra-snapshot-sig-v1\0" ‖ chain_genesis[32] ‖ snapshot_id[32] ‖ manifest_hash)
signature      := compositesig.Sign(ctx = "openinfra-snapshot-manifest-v1", msg = signed_message)
```

- `compositesig` is the ADR-050 §1 composite construction (`control-plane/internal/compositesig`, Rust mirror in `agent-core`). Both halves sign the framed message `"openinfra-composite-v1\0" ‖ paramset(1) ‖ len(ctx) (u16 big-endian) ‖ ctx ‖ message`. The Ed25519 half signs that framed message, not the bare `signed_message`. The big-endian length is the only big-endian field in this format.
- Only `Composite65` (Ed25519 + ML-DSA-65) is accepted for a snapshot manifest. A signature valid under one half only is refused.
- Anchors: the verifier takes `tenant_key_id` (blake2b-256 of the composite public key) from its own anchor, never from the manifest, and takes `chain_genesis` and `snapshot_id` from one source compared with the manifest.

**E. Pinned vectors.** The Go tests `TestVectors` and `TestSignedMessageVector` pin these values; a Rust implementation must reproduce them.

| Name | Input | Output |
|---|---|---|
| content root, text | `openinfra-snapshot-vector-v1` | `099bf974f3f24ceb22f66f7059d9a397ffe7f290e25275a0a7017eb2f2d6b230` |
| content root, exact block | `pattern(4096)`, `pattern(i) = i mod 251` | `72ffecfaabe36e3e1204a0931a447b63e261d3158092111d95c52f951c360a1b` |
| content root, odd count (3 blocks) | `pattern(2·4096 + 5)` | `7ad926b6951261d0921958cf438fb03b9def29792663a8cc219825fd242f3063` |
| record stream, small tree | the entries of `vectorStream` in the test: root, `a.txt`, `d/`, symlink `d/l` | `01002e02e8010000e8030000e803000000f153650000000000000000000000000500612e74787401a0010000e8030000e803000001f15365000000000500000000000000616c70686101006402ed010000000000000000000002f153650000000000000000000000000300642f6c03ff010000000000000000000003f153650000000008000000000000002e2e2f612e7478740000` |
| content root, small tree | the stream above | `198792b166fec067e119e7d2b60c707cc0c8618d8027c105e86291690e3fab4a` |
| sealed block 0 digest | DEK = 32 bytes of `0x11`, id = 32 bytes of `0x22`, pass_salt = 32 bytes of `0x33`, block = `pattern(4096)`, index 0, AAD per C | `cfa3ba22a2ff4d4ed5571e6ba86543d16d7ba3791989ad8abbdbaf8d78462a09` |
| signed message | chain_genesis = 32 bytes of `0x44`, id = 32 bytes of `0x22`, manifest bytes `"manifest"` | `4e6bb50448327b769e71f6f97ddef8d01910c900c31e34e6a811111b65aaf778` |

**F. Open points, not decided here.** Extraction rules on restore (ADR-057 §5) are a separate slice, with their own conditions: the stream is hostile input; links are never resolved while writing; the volume is mounted only after the content root is verified. The Agent-side archiver must open the volume by handle, not by path. Restore output is staging until `Open` returns nil.

## Amendment 2 (Accepted): fixed manifest encoding (closes ADR-055 G8 for snapshots)

Status: Accepted by the repository owner on 2026-12-21 (decision card answer). Written for the security review's condition M1: the verifier must decode the summary from the very bytes that were signed, and must not take it from the caller. A protobuf message would need a consumer analysis and a canonical-encoding rule; a fixed byte layout needs neither, so this amendment uses one. Implementation: `control-plane/pkg/tenantsnapshot/manifest_v1.go` (`ManifestV1.Encode`, `DecodeManifestV1`, `OpenSnapshot`).

**Layout (little-endian).** Fields in this order, no optional fields:

```
magic[8] "OISNAPMF" | u16 format=1 | snapshot_id[32] | chain_genesis[32] | tenant_key_id[32]
| u16 tsi_len | tsi_pub[tsi_len]            (Composite65 public key, 1984 bytes)
| u8 serialization=1 (ARCHIVE_V1) | u32 block_size=4096 | u64 stream_len
| content_root[32] | pass_salt[32] | commit_salt[32] | u64 created_at_block
| u8 consistency (1 CRASH_CONSISTENT, 2 QUIESCED) | u8 reserved=0
| u32 chunk_count | chunk_count × (u32 index | ciphertext_digest[32] | u64 ciphertext_len)
```

- `parent_snapshot_id` is absent in v1. Incremental snapshots need their own format version.
- A decoder refuses: a wrong magic or format, a `tsi_len` of 0 or above 4096, a serialization other than 1, a block size other than 4096, `stream_len` of 0 or above 2^40, a consistency other than 1 or 2, a non-zero reserved byte, a `chunk_count` other than the canonical cut of `stream_len`, a chunk whose index is not its position, and trailing bytes. The encoder applies the same rules.
- The encoding is canonical: one manifest has exactly one byte string, so the signature over those bytes is unambiguous.
- Manifest bytes hold the content root and the chunk digests. They must stay encrypted at rest (the manifest is confidential, ADR-012 §3).

**Verification (one entry point, `OpenSnapshot`).** In this order:

1. Verify the composite signature over `SignedMessage(anchor.genesis, anchor.snapshot_id, manifest_bytes)` (Amendment 1 §D) with the anchor's tenant key id and public key. Nothing is decoded before this succeeds.
2. Decode the manifest bytes (refusals above).
3. Compare the decoded tenant key, public key, genesis and snapshot ID with the anchor. A mismatch is refused.
4. Open the chunks with the summary taken from the decoded fields, not from anywhere else (Amendment 1 §C).

The anchor is supplied by the verifier from its own source. The manifest never supplies it.

**Vectors.** A pinned manifest encoding is a requirement before a second implementation relies on it. Until then, the Go round-trip tests stand in (`TestManifestEncodeDecodeRoundTrip`, `TestOpenSnapshotHappyPath`).

**Restore limits (review E1, E2, E3).** A snapshot with a setuid or setgid mode is refused, not stripped, because the mode is hashed. Its record count is bounded at 2^20 before any write. A link's mode must be 0777. The archiver applies the same two bounds when it writes, so a volume with a setuid or setgid file, or with more than 2^20 − 1 records (the root counts, the end marker does not), is refused before any chunk is sealed: such a volume cannot be snapshotted in v1, and no snapshot is produced that restore would refuse.

## Amendment 3 (Accepted): v1 storage of sealed chunks, packed objects, tenant-client restore

Status: Accepted, decided by the coordinator under the owner's delegation of 2026-12-21 (the recommended option). It is a deviation from ADR-057 §2. Implementation: `pkg/tenantsnapshot/upload.go` and `packed.go` (the tenant service is on `claude/project-thread-g0fdo8-packing`; the ADR text is on this branch).

**Decision requested.** Whether v1 restores snapshots only through the tenant's own client. Recommended: yes. Restore to another provider is a separate ADR (below).

**Layout.** Sealed chunks are stored with the storage client's ordinary `Put`, not one per object. Each object holds up to 63 consecutive sealed chunks, concatenated in index order: 63 × 1,052,672 bytes = 66,318,336 bytes, just under 64 MiB, so the padding is about 1%. Objects are named `snapshots/<snapshot_id>/objects/<object number>`. The location of chunk `i` is derived from its index: object `i / 63`, offset `(i mod 63) × 1,052,672`. The manifest does not change. The manifest is written after the objects, and its signature after the manifest, so a snapshot without a manifest is never complete.

**What this means in practice.**

- Restoring a snapshot, on the same or on another provider, requires the tenant's client to be online. The client reads the storage index, the secrets root and the objects, then gives the provider the sealed bytes or the plaintext to verify.
- Moving a volume to another provider is therefore a tenant action that the tenant's client carries out. The provider cannot do it alone.
- Snapshot creation: see the correction below. The tenant's client signs the manifest in every case.

**What is not solved.**

- **Double encryption (cost, not a weakness).** Each chunk is encrypted once by the snapshot layer and once by the storage client, with two keys, both AEAD. The measured cost on 64 MiB here: the snapshot seal runs at about 494 MB/s, one emulated second AEAD layer at about 874 MB/s (order of magnitude only; the storage client's own format may differ).
- **Provider-to-provider restore (D3).** A storage node serves a blob only to the storage key that wrote it. Another provider cannot fetch a snapshot, even with the locations and the outer key. That needs a tenant-signed read authorization in the node protocol, which needs its own ADR (ADR-068 amendment or a new ADR). It is out of v1.

**Alternatives considered.**

- (a) An entry point in the storage client for already-sealed bytes. It removes the double encryption, but needs an ADR-068 amendment: the client must not be able to tell ciphertext from plaintext, and the snapshot layer then owns padding (nodes refuse blobs under 65,552 bytes), key freshness and erasure. It does not solve provider-to-provider restore. Not chosen for v1: it changes the storage layer for no gain in v1.
- (b) Packed objects through the ordinary `Put`, as above. Chosen.

**Next ADR (not written here).** Provider-to-provider restore: a tenant-signed read authorization for storage nodes, and the restore order that carries it.

**Correction on who uploads (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation for technical ADR texts).** The uploader depends on where the volume is.

- **A volume on a provider:** the Agent uploads the packed objects of this amendment to storage nodes, with `w = 2` acknowledgements, as §4.1 step 4 already says. Only the Agent has the volume's data, so the Agent does the upload. Its write goes under the write grant of ADR-068 Amendment 4 once that is decided. Until then the Agent does not upload, and the snapshot is not started.
- **A volume the tenant holds itself:** the tenant's client writes the packed objects with the ordinary `Put`, as this amendment describes. No provider is involved.

In both cases the layout, the object names, the 63-chunk objects and the order of writes (objects, then manifest, then signature) are unchanged, and the tenant's client signs the manifest. Creation for a provider's volume therefore needs the tenant's client only for the signature, not for the upload.

## Amendment 4 (Proposed): the snapshot order, its replay rule and its ledger

Status: Accepted 2026-12-21, decided by the coordinator under the repository owner's delegation. It fixes the bytes of the tenant's order (§4.1 step 1), which §4.1 does not give, and the rules an Agent applies before it reads the volume. Implementation: `provider-agent/crates/agent-snapshot/src/order.rs`, `ledger.rs`, `run.rs` (the archiver PR; not wired to any caller yet).

**Signed message.** The tenant signs, with its composite key under the context `openinfra-snapshot-order-v2`:

```
ORDER_DOMAIN ("openinfra-snapshot-order-v2\0")
‖ chain_genesis (32)        ‖ provider_id (32)      ‖ lease_id (u64 LE)
‖ volume_id (32)            ‖ snapshot_id (32)      ‖ sequence (u64 LE)
‖ consistency (u8: 1 CRASH_CONSISTENT, 2 QUIESCED)
‖ expires_at_block (u64 LE) ‖ SHA-256(dek_wrapper)
```

The order carries `dek_wrapper`, the snapshot DEK sealed to the provider (ADR-045 §3). The signature covers its hash, so a relay cannot attach another wrapper to a valid signature. The order's bytes outside the signed message are its `tenant_public_key` and the signature.

**Checks, in this order, before the volume is read.**

1. The Agent's own lease tenant key must match the order's `tenant_public_key`.
2. `chain_genesis`, `provider_id`, `lease_id` and `volume_id` must equal the Agent's own values. A signed order moved to another lease or provider is refused.
3. The consistency mode is 1 or 2. Mode 2 is refused until ADR-057 stage 3.
4. `expires_at_block` is not below the finalized block height the Agent observes now (expired).
5. `expires_at_block` is at most `now + MAX_ORDER_LIFETIME_BLOCKS` (14,400 blocks: 12 hours at the 3-second block time, `BLOCK_TIME_SECS`). A longer order is refused.
6. The composite signature verifies (both halves, ADR-050 §1).
7. **Replay.** `sequence` is strictly greater than the highest sequence recorded for the same `lease_id`. The rule is per lease, not per snapshot ID, so an older order cannot come back after a newer one whatever its snapshot ID, and another lease cannot use up this lease's sequence.

**Ledger.** The highest sequence per lease is an append-only file of `"<lease_id> <sequence>\n"` lines. A record is synced to disk before the pass starts. A failed record refuses the pass. On load, bytes after the last newline are dropped: they were never synced, so no pass started under them. A malformed complete line fails the open, and the Agent refuses to snapshot rather than guess. The ledger is local to the Agent's state directory and is not replicated.

**DEK unwrapping.** After the checks above and before the sequence is recorded, the Agent opens `dek_wrapper` with the provider's encryption key (ADR-045 §3 HPKE, X-Wing), under the label `dek_wrap_info(chain_genesis, lease_id, volume_id, snapshot_id)`: the domain `openinfra-snapshot-dek-wrap-v1\0` followed by those fields. The wrapper therefore opens only for this snapshot on this lease, chain and volume, and no other envelope opens as one (security review O3). The plaintext must be exactly 32 bytes. A wrapper that does not open, or is not 32 bytes, refuses the pass and burns no sequence. The DEK and the opened buffer are zeroed after the pass.

**Ledger, marker and loss.** The ledger is an append-only file of `"<lease_id> <sequence>\n"` lines, synced before a pass starts. A failed record refuses the pass. On load, bytes after the last newline are dropped, since they were never synced. A malformed complete line fails the open. A marker file, written with the first ledger, tells a first start from a lost file. If the ledger is missing while the marker exists, the Agent records the block at which it noticed the loss plus `MAX_ORDER_LIFETIME_BLOCKS` in a loss file, refuses snapshots until that block, and then starts an empty ledger. By then every order that could be replayed has expired.

**Limits.** (a) A copy of the whole state directory taken before a sequence was recorded still carries its ledger and marker, and the Agent cannot see it. (b) Deleting the marker and the ledger together looks like a first start, and the Agent cannot tell it from one. In both cases only the order's expiry bounds a replay, to at most 12 hours after the Agent first sees the order. The guard needs a finalized height from its caller and refuses to open without one. The ledger is local to the Agent's state directory and is not replicated.

**Not decided here.** The value of the expiry cap and of the block time (design choices for the owner's review; the block time is taken from the runtime's slot duration), and how the Agent learns the finalized block height it compares with. Wiring rules, not yet written: one ledger writer per state directory (file lock), one pass at a time per lease, and a minimum interval between accepted orders, because each accepted order costs a full pass.

Tenant key at delivery (field 20, rule 5): the Agent checks the Ed25519 half of the tenant's composite key against the lease consumer, and stores the key with the workload record. The ML-DSA-65 half is vouched for only by the spec commitment that the tenant's account put on chain. Nothing proves that the tenant holds the ML-DSA key; a wrong ML-DSA half only stops the tenant from ordering its own snapshots.

## Amendment 5 (Accepted 2026-12-21, decided by the coordinator under Florian's delegation): scheduled backups and retention (v1)

Status: **Accepted 2026-12-21, decided by the coordinator under Florian's delegation** (accepted with two changes, below). Scope: the tenant's client only, as the coordinator set for v1.

## Decision

1. **The tenant's client runs the schedule.** There is no daemon in our code and no Portal scheduler. Open question 8 (pre-signed orders for a Portal) stays open.
2. **One backup per run.** `tenantctl snapshot run --volume <dir> --archiver <bridge> --keep-last N` creates one snapshot of the volume, verifies it, and then prunes. The cadence belongs to the operating system: a systemd timer or a cron line runs the command. The docs show both.
3. **Pruning rules.**
   - Only snapshots that verify count toward N.
   - Pruning never leaves fewer than N verified snapshots. If fewer than N verify, nothing is pruned.
   - **An unverified snapshot is never destroyed automatically.** A failure may be temporary (storage nodes down), and destroying its key would lose a good backup. `run` and `prune` leave it and report it. Destroying it needs `--destroy-unverified <ID>`, which names the ID.
   - Pruning never runs if the new backup failed to create or to verify.
   - Pruning destroys keys (ADR-057 §4.2), which cannot be undone. `snapshot prune` is a dry run by default and needs `--yes` to destroy. `snapshot run` prunes only when `--keep-last` is given explicitly; that flag is the tenant's consent for that run.
4. **One run at a time.** A lock file in the vault directory, held with flock. A second run fails at once. The kernel releases an flock when its holder dies, so a crash or power cut does not block later runs (a test runs a real process that dies holding the lock).
5. **Crash safety.** The catalog (the list of this tenant's snapshots with their public anchors) is written after each step: after the verified backup is added, and after each prune. A crash between the backup and the prune leaves the new snapshot in the catalog and prunes nothing; the next run prunes normally.
6. **Catalog.** `catalog.json` in the vault directory holds, per snapshot, its ID and anchor (identifiers and public values only, no keys). It is written atomically (temp file, sync, rename).

## Not decided here

- Cadence and retention per tenant beyond `--keep-last` (for example, daily, weekly, monthly tiers).
- Portal-driven schedules and pre-signed orders (open question 8).
- Billing of storage held by snapshots (ADR-078 metering).
- Cross-provider restore (ADR-057 Amendment 3 defers it to its own ADR).

## Consequences

- A volume backed up on a timer keeps its last N verified snapshots. A lost tenant machine keeps nothing: the catalog and the vault are the tenant's to back up, and the vault rule of §4.2 applies to any copy.
- Erasure still means destroying the wrapper: prune uses the same erase as `snapshot forget`.


## Amendment 6 (Accepted 2026-12-21, decided by the coordinator under Florian's delegation): what CRASH_CONSISTENT means for a volume in use

Status: **Proposed**. Corrects §6 (Consistency) and Amendment 4's CRASH rule. The default is kept; its meaning is made exact.

## Why

§6 names the default `CRASH_CONSISTENT` and says "the archive is taken from the running volume". Reading the files one after another while the workload writes does not give a state a power cut could leave: the files come from different moments, so a database's log and data may not match, and its recovery can fail without a message. The name promised a single moment that the reading did not provide. This amendment makes CRASH_CONSISTENT mean exactly that, and it costs a short pause.

## The rule

1. **CRASH_CONSISTENT means one moment.** For a volume mounted by a running container, the Agent pauses every container that mounts it, flushes the file system, reads the volume, and resumes. Pausing and flushing happen while every writer is stopped, so the archive is what a power cut at that moment would leave.
2. **The pause has a ceiling, set by the Agent.** The order format has no pause field, so the tenant cannot set the length. The Agent's own ceiling applies to every pass. When the read has not finished at the ceiling, the Agent resumes the containers, fails the pass, and publishes no manifest. There is never a silent partial backup.
3. **The workload always resumes.** On error, on timeout, and after an Agent restart during a pause. The Agent keeps a durable record of the containers it paused, written before each pause and removed after each resume. At restart it resumes what the record names and is still paused. It never resumes a container that it did not pause.
4. **Another writer means refusal.** If any container that mounts the volume is not run by the Agent, the pass is refused before anything is paused. A pause the Agent cannot account for is not allowed.
5. **A volume mounted by nothing needs no pause.** The flush and the read still run, so the archive is still one moment.
6. **QUIESCED stays refused** until copy-on-write storage exists (§9 stage 3). A tenant that asks for QUIESCED gets a refusal, never a CRASH_CONSISTENT pass in its place.

## What the tenant sees

The manifest records the mode used. A CRASH_CONSISTENT snapshot means the one-moment rule above, and the client shows the pause ceiling in force when it was taken.

## Not decided here

- A tenant-set pause limit. It would need a new order field, which changes signed bytes. Not proposed until the coordinator decides.
- Application-consistent snapshots (flush hooks inside a workload). Out of scope, as §6 already says.
- Copy-on-write storage, which would let the pause last an instant instead of the read.

## Consequences

- A snapshot of a busy volume pauses its workload for at least the read time, bounded by the ceiling. Operators set the ceiling; the default must be stated before the feature is turned on.
- Until the Agent's pause path is wired in, the flag `OPENINFRA_AGENT_SNAPSHOTS_ENABLED` must stay off, since a CRASH pass without a pause does not meet this rule.

**Accepted 2026-12-21, decided by the coordinator under Florian's delegation**, with two additions:

1. No container that mounts the volume may be started or resumed by the Agent while the read runs. A container paused before the pass counts as stopped: it is not recorded, not paused, and not resumed.
2. The default ceiling is 60 seconds, visible to the tenant before signing. A volume that needs longer fails with a clear message saying so. No tenant-set limit and no new order field in v1.

# ADR-057 Amendment 4, addition (Accepted 2026-12-22): order transport, tenant binding, one pass per volume

Status: **Accepted 2026-12-22, decided by the coordinator under Florian's delegation**. An addition to Amendment 4 (which stays Accepted). Adds rules the caller needs; it changes no signed bytes.

## (a) Transport

1. The order reaches a pull-mode Agent through the mailbox the Agent already pulls for spec delivery (ADR-045), as its own envelope kind, `snapshot_order_v1`.
2. An order is never read as a spec, and a spec never as an order. An unknown kind is ignored and logged.
3. The mailbox's existing size and rate limits apply to orders unchanged.
4. Push mode refuses orders. An order is accepted only when the finalized chain answers the reads in (b); if the chain does not answer, the order is refused. Such a refusal is temporary: it happens before anything is written to the ledger, so the same signed order can be sent again until it expires. Once a pass has started, the replay rule (check 7) applies.

## (b) Tenant binding

5. When a spec is delivered, the Agent verifies the tenant's composite key (DeployRequest field 20, optional, committed under spec v3) and stores it in the workload record with the consumer account the delivery was checked against. Checks, in order: the spec's hash matches the finalized on-chain commitment; the key is the Ed25519 + ML-DSA-65 composite form; its Ed25519 half equals the finalized lease's consumer account. Any mismatch refuses the spec. A tenant whose account is not an Ed25519 key (sr25519, multisig) cannot use snapshots yet and gets that refusal, also in tenantctl. The key is public; no separate hash is needed for the ML-DSA half, since the committed spec binds it.
6. An order is accepted only if all of these hold:
   - the record holds both values. A record delivered before this addition holds neither, so orders for it are refused;
   - the order's `tenant_public_key` equals the stored key (check 1);
   - the finalized lease's consumer, read again when the order arrives, equals the stored account;
   - the finalized lease is live and assigned to this provider at that moment.
7. `workload_id` and the volume come from the Agent's own record for the lease, never from the order. The order's `lease_id` and `volume_id` must equal the record's (check 2).

## (c) One pass at a time per volume

8. The caller holds a lock per volume for the length of a pass. An order for a volume whose pass is running is refused, not queued. As in rule 4, this refusal is temporary and writes nothing to the ledger, so the tenant may send the same order again until it expires.

## Unchanged

Checks 3 to 7 of Amendment 4, the ledger, the DEK unwrap and the replay rule are unchanged.

**Implementation status (checked against main, 2026-12-23).** Built: (c), the per-volume lock in the caller (`caller.rs`, `VolumeBusy`); the CRASH-only rule (`run.rs` refuses any other mode before the ledger write); the `tenant_public_key` field 20 on `DeployRequest` (`agent.proto`). Not built: (a), the transport: no `snapshot_order_v1` kind exists and no Agent loop is started; the order route on the mailbox (`/snapshot-orders/`) is a separate, switched-off route; (b) step 5, the Agent's storage of the tenant key in the workload record, is not implemented. Until those land, no Agent accepts an order, so rules 4 to 7 hold on paper only.


## Amendment 8 (Accepted): the manifest return record

Status: **Accepted** (coordinator, under the project owner's delegation for purely technical ADR texts). An addition to Amendment 7. It fills the mailbox return path that §4.1 step 4 names and that no code has yet. It changes no signed bytes of the manifest, the order or the commitment.

## Why

After the Agent uploads a snapshot's chunks (§4.1 step 4), the tenant needs the **unsigned** manifest and chunk list to sign and commit it. The return path must not be the Control Plane (§4.1), and it must not let a mailbox operator substitute an old or foreign manifest, or learn the volume's sizes.

## What the manifest reveals

`stream_len`, `ciphertext_len` per chunk, and the chunk count are the sizes of the volume. A mailbox operator must not learn them, so the manifest is **sealed to the tenant** before it is returned. `content_root`, the digests and the tenant's public key are not secret, but they travel inside the sealed bytes, so nothing in the record is readable to the mailbox except the lease, the snapshot identity and the hash of the sealed bytes.

## The rule

1. **Who signs.** The Agent signs the return record with its provider composite key (ADR-050 stage 1). The mailbox checks only the Ed25519 half of that signature, the first 64 bytes, under the lease's provider key as it is present on the finalized chain. This check is an entry filter, not evidence: a mailbox that accepts a record has not verified the snapshot. The tenant never gives the Agent a signing key (§4.1 step 4), and the record is not the tenant's evidence: only the tenant's TSI signature on the manifest makes a snapshot valid (§3.3).
2. **What the record names.** `format_version` `1`; `chain_genesis`; `lease_id`; `snapshot_id`; `order_sequence`, the sequence of the order that produced it; `sealed_manifest_hash`, the SHA-256 of the sealed manifest bytes; and either the sealed manifest itself, or, when it does not fit a mailbox entry, the storage blob id and size of the sealed manifest, stored with the chunks at `w = 2`. The record also names the provider's composite key id.
3. **Sealed under the snapshot's own key.** The sealed manifest is encrypted with ChaCha20-Poly1305 under a key derived from the snapshot's DEK: `manifest_key = HKDF-SHA256(ikm = DEK, salt = empty, info = "openinfra-snapshot-manifest-seal-v1" ‖ chain_genesis ‖ snapshot_id)`, with a random 12-byte nonce, and the associated data `lease_id ‖ snapshot_id ‖ order_sequence`. The order carries no tenant encryption key, so the DEK is the only key the tenant and the Agent share: the tenant holds the DEK it generated for the order (§4.1 step 1), and the Agent holds it during the pass. A mailbox sees only ciphertext.
4. **Three records per lease.** The mailbox keeps the last three records of each lease, by `order_sequence`. A record whose sequence is not above the newest one held is refused.
5. **Accepted for seven days after the lease's end.** The mailbox accepts the lease's records up to 201,600 finalized blocks after the lease's end, which is seven days at the 3-second block time (`BLOCK_TIME_SECS`). A record is accepted when its composite signature verifies under the lease's provider key and the lease's end block is known; the lease does not need to be Active, so a lease that has ended still takes its records for those seven days. Once that count is reached it drops the lease's records and refuses any later one.
6. **What the tenant checks.** The tenant opens the record only if both halves of the composite signature verify under the provider's composite public key. That key's blake2b-256 is `provider_key_id`, and its Ed25519 half is the lease's provider key on the finalized chain. The tenant accepts nothing if either half fails or the composite key is missing. The genesis and lease id match the tenant's own order, the `snapshot_id` is one it ordered, and `order_sequence` is the sequence it signed. A record for another lease, another snapshot or an older sequence is refused.
7. **Size.** The sealed manifest is bounded by the mailbox entry limit. Above it, the blob path of rule 2 is used. A manifest above the archive's total limit (`MAX_TOTAL`) is never produced (Amendment 6 and the size rule of §4.1).
8. **A failed return keeps the snapshot pending.** The Agent does not resume or pause anything for it: the workload has already resumed (the pass and its pause end before the upload). A return that fails leaves the snapshot without a manifest, and the tenant reports it `PENDING_FINALITY` or fails it, never complete (§4.1).

## Not decided here

- The mailbox route and its HTTP shape. The record's byte layout is given under Changes, so no proto message is needed for it.
- Whether a blob-path manifest is read through the storage client's ordinary `Put` and `Get`, which the storage slice decides.
- The retention of a sealed manifest after the tenant has committed the signed one. Until decided, the record stays for the seven days of rule 5.

## Consequences

- The tenant receives a manifest it can open only with its own key, from a record it can tie to its order and to the lease's provider.
- The mailbox operator learns the lease, the snapshot identity, the order sequence and the size bucket of the record. The exact size stays sealed.
- The Agent gains one signed write per snapshot, to the lease's mailboxes. It is a separate write path, with its own route and its own checks, and it is not part of the restore.

### The volume id (Amendment 8, rules 9 and 10)

9. **One volume id, the one already in use.** The order's `volume_id` is the one ADR-057 Amendment 4 defines: `SHA-256("openinfra-volume-id-v1\0" ‖ volume UUID text)`. The Rust function is `volume_id_of` in `agent-snapshot/src/caller.rs`, the Go function is `VolumeID` in `control-plane/pkg/tenantsnapshot/volume_id.go`, and the shared vectors are in `sdk/vectors/snapshot-volume-id.json`. This amendment adds no second formula.

   The tenant can compute it before its first order. The Control Plane generates the Cinder UUID when the tenant creates the volume, and the tenant reads it back in its own project. The lease id is not part of this id: the order signs it on its own.

10. **The lease id is one canonical spelling.** The Agent accepts a lease id only as an unsigned 64-bit decimal with no sign, no space and no leading zero. Any other spelling is skipped, with a log line that says so.

### Changes to the return record

These extend rules 1 to 10. Where they differ from the text above, these govern.

**Fixed layout.** The return record is a fixed byte layout, little-endian, with no optional fields: `format_version` u16 = 1 ‖ `chain_genesis`[32] ‖ `lease_id` u64 ‖ `snapshot_id`[32] ‖ `order_sequence` u64 ‖ `sealed_manifest_hash`[32] ‖ `bucket` u32 (bytes) ‖ `storage` u8 (0 inline, 1 blob) ‖ `blob_id`[32] ‖ `blob_size` u64 ‖ `provider_key_id`[32] (blake2b-256 of the composite public key, ADR-050 §1) ‖ composite signature. When `storage` is 0, `blob_id` and `blob_size` are zero-filled. A decoder refuses any `format_version` other than 1, any `storage` value other than 0 or 1, and trailing bytes.

**Signature checked before storing.** The return record is signed with the provider's composite key, over `SHA-256("openinfra-snapshot-manifest-return-v1\0" ‖ every field above, in order, except the signature)`. The signature therefore covers the format version, the storage tag, and the blob id and size, which are zero-filled when the sealed manifest is inline. The mailbox verifies it under the lease's provider key, read from the finalized chain, before it touches the held records. A record that fails the check is refused, and the held records are left unchanged.

**Padding.** The sealed plaintext is padded to the smallest bucket of `{4 KiB, 16 KiB, 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB}` that holds it. A bucket above the mailbox's entry limit is stored as a blob, padded to its bucket too. **What stays visible to a mailbox:** the lease id, the snapshot id, the order sequence, the provider key id, the hashes, the blob id, and the bucket, which is a volume-size class of four-fold steps. **What stays hidden:** the stream length, the chunk count, and every chunk length, which all sit inside the sealed manifest.

**Where the sealed bytes go (inline).** When `storage` is 0, the mailbox entry is the record's fixed fields, then its composite signature (the Composite65 length), then the sealed manifest: the 12-byte nonce, the ciphertext of `bucket` bytes, and the 16-byte tag. The sealed bytes are not in the signed digest; their SHA-256 is `sealed_manifest_hash`, so the signature covers them through it. When `storage` is 1 (blob), the entry is the record alone, and the sealed bytes are the blob. A reader refuses an inline entry whose sealed tail is not exactly the bucket's size.

**The nonce and the key.** The nonce is 12 random bytes, drawn for each seal, and it is the first 12 bytes of the sealed bytes. The key is `HKDF-SHA256` with an empty salt, over the DEK. Every integer in the associated data and the HKDF info is written as u64 little-endian, as the fixed layout does.

**Padding and its removal.** The sealed plaintext is the manifest's true length as u64 little-endian, then the manifest, then zero bytes up to the bucket. A reader takes the length from the first eight bytes, refuses a length that does not fit the bucket, refuses any non-zero byte after the manifest, and refuses a bucket that is not the smallest one that holds the manifest.

**Retention in the mailbox.** The mailbox keeps the last three records per lease, by order sequence (rule 4), and drops them 201,600 finalized blocks after the lease's end (rule 5). The record names no volume, so the count is per lease, not per volume. Within these bounds, the mailbox's own byte limit per lease still applies: a record that would exceed it is refused, and the snapshot has no manifest (rule 8).

**What the tenant checks before it signs (replaced by Amendment 9, except the first check, the signature, which stays).** After it opens the record and the manifest:
- the record's composite signature verifies under the lease's provider key read from the finalized chain;
- the record's `chain_genesis`, `lease_id`, `snapshot_id`, `order_sequence` and provider key id match the tenant's own order;
- `format_version` is `1`; `chain_genesis` and `snapshot_id` match the order; `tenant_key_id` and `tenant_tsi_public_key` are the tenant's own TSI key; `serialization` is `ARCHIVE_V1`; `block_size` is 4096; `consistency` is the order's; `parent_snapshot_id` is empty;
- `chunks[]` are indexes `0` to `n − 1`, each in order, and each `ciphertext_len` is the length its position implies; their sum is consistent with `stream_len`;
- `commit_salt` and `created_at_block` are set by the tenant itself: it re-encodes the manifest with its own values when it signs, and the values the Agent returned for them are not used. `created_at_block` is no higher than the finalized head the tenant reads;
- every chunk is fetched and its `ciphertext_digest` checked, and every block is decrypted with its AEAD tag verified, so the plaintext tree recomputes to `content_root` (§3.3 steps 5 and 6). `content_root` is over the plaintext blocks and the digests are over the ciphertext, so no sample of digests proves the root. The tenant's client therefore reads and decrypts every chunk before it signs, because its signature is what makes the snapshot valid. **Cost for 1 GiB (estimate, not measured):** about 1 GiB of ciphertext downloaded from storage, read from one replica, plus about 1 GiB of ChaCha20-Poly1305 decryption and SHA-256 hashing on one core, which is a few seconds of CPU at typical speeds. The download bounds the time, not the hashing.

Only then does the tenant sign the manifest (§4.1 step 4).

**A record made before a key rotation.** A record is signed under the provider's composite key as it is when the pass returns it. If the provider rotates its key (ADR-049 Amendment 6) after the mailbox holds the record, the mailbox checks the Ed25519 half of any new record under the key present on the finalized chain (rule 1). A record that the Agent signs again under the present key replaces the held record at the same sequence when every signed field except `provider_key_id` is equal and the sealed tail is the same. The replacement keeps the place, the lease's highest sequence does not change, and the bytes are counted once. Any other record at a held sequence is refused. The tenant accepts a record only under the composite key whose blake2b-256 is `provider_key_id` (rule 6), so a record under a key that was rotated away never opens. If no record under the present key is held, the snapshot has no manifest, and the tenant reports it `PENDING_FINALITY` or fails it, as rule 8 says. The tenant does not sign a manifest from a record it cannot verify. A record is kept for the seven days of rule 5 only while the mailbox takes it.

**The lease taken directly on chain.** A tenant that takes its lease directly on chain, without the Control Plane, has no Cinder record, so it cannot read the volume UUID the volume id needs (rule 9). In v1, snapshots are refused for such leases: the Agent refuses an order whose volume id it cannot match to a volume, and the tenant is told so before it orders. Offering snapshots for them needs the volume UUID on the on-chain lease, which is a separate decision.

## Amendment 9 (Accepted 2026-12-24, decided by the coordinator under the repository owner's delegation): the pass summary

Status: **Accepted**, decided by the coordinator under the repository owner's delegation for purely technical ADR texts. It changes the plaintext of the sealed return record of Amendment 8 and the checks the tenant's client makes before it signs. It changes no signed bytes of the manifest, the order or the commitment.

## Why

Amendment 8 has the Agent return the unsigned manifest, sealed to the tenant. The Agent cannot fill every manifest field: `commit_salt` is drawn by the tenant (§4.3), and `created_at_block` is the finalized height the tenant observes. So the Agent returns the facts of the pass, a **pass summary**, and the tenant's client builds and signs the manifest from them. The container of Amendment 8 is kept as it is: its fields, signature, nonce, key, padding and retention are unchanged.

## The rule

1. **The summary has its own format.** The sealed plaintext is the pass summary, which starts with its own magic `OISNAPSM`. It is never read as a manifest, and a manifest (magic `OISNAPMF`) is never read as a summary.

2. **Only the facts of the pass.** The summary holds the snapshot id, the chain genesis, the lease id, the order sequence, the volume id, the stream length, the content root, the pass salt the Agent drew for the pass, the consistency, and the chunk list. It holds nothing the tenant can compute itself: not `commit_salt`, not `created_at_block`, and not the tenant key id or the tenant public key, which come from the order.

3. **The consistency really achieved.** The summary states the consistency the pass achieved. The tenant refuses a summary whose consistency differs from the one in its order.

4. **Read back and decrypt before signing.** The tenant's client reads back and decrypts every chunk, and recomputes the content root, before it signs. This replaces the looser "verifies stored chunks" wording above. The rule that the signature is made only after the checks is unchanged.

5. **Shared vectors.** The Rust encoder (`provider-agent/crates/agent-snapshot/src/pass_summary.rs`) and the Go encoder (`control-plane/pkg/tenantsnapshot/summary_v1.go`) pin the same bytes for two vectors, one chunk and two chunks, in their tests. A change to either encoder must change both and the vectors.

## The layout

Little-endian throughout:

`magic[8] "OISNAPSM" | u16 format=1 | snapshot_id[32] | chain_genesis[32] | u64 lease_id | u64 order_sequence | volume_id[32] | u8 serialization=1 | u32 block_size=4096 | u64 stream_len | content_root[32] | pass_salt[32] | u8 consistency | u8 reserved=0 | u32 chunk_count | chunk_count × (u32 index | ciphertext_digest[32] | u64 ciphertext_len)`

A decoder refuses a wrong magic or format, a serialization, block size, consistency or reserved byte it does not know, a stream length out of range, a chunk count that is not the canonical cut of the stream, a chunk whose index is not its position, a chunk whose length is not its cut, and trailing bytes. An encoder refuses exactly what the decoder refuses.

The length of each chunk is the sealed size of the blocks its place in the cut holds: 4112 bytes per block (4096 bytes of plaintext and a 16-byte tag), 256 blocks in every chunk but the last, which holds the rest. Both readers check this.

## What the tenant's client checks before it signs

This list replaces the list under Amendment 8's "What the tenant checks before it signs", except that Amendment 8's first check, the signature of the return record, stays.


1. It opens the return record and decodes the summary (rule 1).
2. The chain genesis, lease id, snapshot id, order sequence and volume id match its own order.
3. The consistency is the order's (rule 3).
4. The chunks are the canonical cut of `stream_len`: their count, their indexes in order, and their ciphertext lengths.
5. It reads back and decrypts every chunk, and recomputes the content root (rule 4), and each ciphertext digest matches the summary.
6. Only then does it fill `commit_salt` and `created_at_block` (no higher than the finalized head it reads), encode the manifest with its own key id and public key, and sign it under its TSI key (§3.3, §4.1 step 4).

## Not decided here

- The mailbox route. The return record's container and the blob path of Amendment 8 rule 2 apply unchanged to a summary too large for an entry.
- The retention of the summary after the tenant has committed the signed manifest. Amendment 8's seven days apply until it is decided.
## Amendment 7 (Proposed): the order sequence floor, the tenant's read of it, and the restart limit

Status: **Proposed**, for the security read before any code. An addition to Amendment 4 (which stays Accepted). It changes no signed bytes: the order and the PUT digest are the same. It fixes how a sequence is chosen and what a tenant does when it has lost its state.

## Why

Amendment 4 says a sequence is used once and only goes up. It does not say how a tenant learns the number to go above. A tenant that numbers its orders as "highest written + 1" can be refused for good when its own state is lost, and nothing tells it why. The same is true when an order was refused and the tenant does not know the highest sequence the mailbox has accepted.

## The rule

1. **Only the consumer writes.** An order is written by the lease's consumer, with its own key, under the existing PUT digest. No other key may write or replace an entry.
2. **The floor.** The mailbox accepts a sequence only above the highest sequence it has ever accepted for the lease, and no more than the gap above it (Amendment 4 and the mailbox limits). A sequence is never reused, even after its entry has been dropped.
3. **A refusal names the number, signed by the tenant.** A PUT refused for its sequence is answered with the tenant's own signed PUT of the highest sequence the mailbox has accepted for the lease. The mailbox keeps that signed PUT in the lease's record and sends it only after it has verified the signature of the refused PUT: an unsigned or forged PUT gets no number. The tenant rebuilds the PUT digest with its own chain genesis and this lease's id, then verifies the signature on the answer before it uses the number, and takes the sequence only from a signature that verifies under its own key. Because the digest carries the lease id, a mailbox cannot show a PUT of another lease with a higher number. The mailbox keeps the signed PUT in its durable record (the file of #1099), so a restart does not lose it; that file's format grows to hold the signed PUT in the code PR of this amendment. A mailbox cannot name a higher number on its own, because it has no signature that would verify for one. The tenant then signs its next order above the verified number.
4. **The floor read.** The consumer reads the floor of its own lease with a signed request, under its own key and a context of its own, over the chain genesis and the lease id. The answer carries two numbers: the highest sequence the mailbox has accepted for the lease, given as the tenant's own signed PUT as in rule 3, and the highest sequence the Agent has reported as done for it. The tenant verifies the signature on the first number before it uses it. The read needs no ledger and no order.
5. **Choosing a sequence.** A tenant that has lost its state reads the floor, then signs at the larger of the two verified numbers plus one. A tenant that keeps its state uses its own last sequence plus one, and checks it against the floor when a PUT is refused. A number the tenant has not verified is never used.
6. **A replayed answer is harmless only when it is too low.** A replayed answer is an older signed PUT, so it names a lower number; the next refusal names the right one, and the tenant spends one more refusal. A replay cannot name a higher number, because the tenant verifies every answer under its own key.

## The Agent's hint

8. **Reaching a sequence far above the ledger.** The Agent keeps the sequences it has run for each lease. An order whose sequence is far above the ledger is reached through the lowest sequence the mailbox holds for the lease, which the Agent uses as a starting hint for its scan. The hint is the mailbox's lowest held sequence, not the Agent's ledger. The scan moves onto a sequence only after the order at that sequence verifies (the consumer's signature and the lease facts). The hint alone is never taken as a sequence. The gap limits of Amendment 4 still apply, so the scan does not jump more than the mailbox allows.
9. **If the mailbox lost its file.** Its floor is gone and the Agent cannot rebuild it. Until a decision is made, only the tenant's own state helps: its signed PUTs and its own last sequence, as in rule 5. The floor is not restored from the Agent's ledger, because the ledger holds what the Agent ran, not what the mailbox accepted.

## The restart limit

7. After an Agent restart, the interval between passes and the volume locks are not kept, so one extra pass may run right after the restart. The ledger and its marker are kept. The extra pass takes its order under the ledger's replay rule (check 7 of Amendment 4), so it cannot replay a used sequence; the cost is one extra read of the volume. This is accepted and documented; no state file is added for it.

## Not decided here

- The Agent's report of the highest sequence done. The floor's second number needs a provider-signed write from the Agent to the mailbox: its route, its bytes and its checks. Until that is decided and built, the second number reads as 0, and the tenant uses the first alone.
- A floor read that carries a freshness bound. Not needed while a replayed answer is harmless (rule 6).

## Consequences

- A tenant that loses its state does not stay stuck: one read and one refusal at most.
- The mailbox gains one signed read and a richer refusal. Neither changes the stored bytes or the replay rule.
- The Agent's report of the highest sequence done, when it is decided, is the only part that adds a write path. It is a separate amendment.
