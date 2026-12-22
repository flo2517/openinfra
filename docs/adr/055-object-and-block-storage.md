# ADR-055: Object and block storage: S3-compatible objects and replicated volumes

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended answers to the questions in the Decisions section were accepted, except the economy questions, which stay open). Acceptance lifts the AGENTS.md storage prohibition for #58 and #59 only. It does not authorize implementation: gates G1 to G8 still apply before code. Refs #58, Refs #59.

Corrected by [ADR-068](068-storage-nodes-and-encrypted-objects.md) (accepted 2026-12-21): the wrapped data
key is kept only in the tenant's index, not with the ciphertext (§3), and the S3 gateway runs on the tenant's
machine (§4). ADR-068 also opens the first slices of #58.

Amended by [Amendment 1](#amendment-1-multipart-upload-and-byte-ranges-on-the-s3-gateway-accepted-2026-12-21-decided-by-the-coordinator-under-florians-delegation)
(2026-12-21): the S3 gateway also serves multipart uploads and byte ranges (§5, open questions 10 and 11).

Written by Claude Code at the repository owner's request, as the gate ADR for issue #58 (S3-compatible
object storage) and issue #59 (replicated block volumes). Both issues name the ADR gate as a blocker and
state that no implementation starts before acceptance.

**Numbering note.** `docs/adr/` on `origin/main` at the base commit `645b49f` ends at `051`; `052`–`054`
are not on `main` at the time of writing. This document takes `055` as the number the request assigned.
Open pull requests were not checked for competing numbers.

## Context

### Why this gate is needed

`AGENTS.md:45` prohibits decentralized storage until the ADR-012 §6 gate is accepted. That gate is named
`ADR-021` and covers "#35, #58, #59". [ADR-037](037-content-addressed-frontend-distribution.md) (Accepted)
settled that gate only for #35's static dashboard assets, and its §12 says that #58/#59 "need their own
accepted ADR before that prohibition lifts for them." Until this ADR is accepted, the prohibition still
applies to #58 and #59 in full.

This ADR is that gate for #58 and #59 only. It does not lift the prohibition on any other storage
mechanism, and it does not reuse or reopen ADR-037's slice.

The two issues cite "ADR-018" as the blocking gate. ADR-012 §6 now assigns the slashing gate to that number, and [ADR-036](036-provider-slashing-economics.md)
fulfilled it. The storage gate is the one ADR-012 §6 names as ADR-021. This ADR treats the issue text's
"ADR-018" as a stale reference to that storage gate and does not rely on the number.

### Judging standard

Every choice below is judged against the Control-Plane-kill test of [ADR-043](043-control-plane-optional-end-state.md)
§2 (rows K1–K9), and against ADR-043 §1's rule that a Portal may never hold an origin, be the sole source of
a fact, or sit on a tenant's data path. Storage must keep working with the Control Plane down. This ADR
adds no Control Plane authority, not even transitionally.

### What exists today (checked against source)

**1. No tenant-facing object storage exists.** A search of `control-plane/internal`, `provider-agent/crates`
and `blockchain/pallets` for `S3`, `swift`, `ipfs` and `kubo` finds only the ADR-037 static-asset path:
`control-plane/internal/frontendrelease/build.go:17-48` shells out to `ipfs add` for the dashboard bundle,
and `deployments/docker-compose.yml:109-112` runs an `ipfs/kubo` service bound to `127.0.0.1`. Neither is a
tenant object store. No S3 wire surface, bucket, or object type exists in the repository.

**2. Block volumes exist only as host-local Docker named volumes (ADR-034, implemented).** The following
was read in the files named:

- `control-plane/migrations/000021_cinder_volumes.sql` defines `cinder_volumes`. Its `encrypted` column
  defaults to `false` (line 72). The file contains no statement that sets it to `true`, and I found no
  write path that does.
- `control-plane/internal/openstackapi/cinder/postgres.go:155-161` (`AttachVolume`) binds a volume to one
  `provider_id` at first attach, using `UPDATE … WHERE state = 'available' AND (provider_id IS NULL OR
  provider_id = $3)`. A volume therefore never moves between providers.
- `provider-agent/crates/agent-executor/src/lib.rs:186-187` names the Docker volume
  `openinfra-volume-{volume_id}`. `:82` is `ContainerSpec.volume_mounts`. `:665-683` is `ensure_volume`
  (`bollard` `create_volume`). `:707-737` is `remove_volume_securely`, which zero-fills the regular files of
  the volume's mountpoint (`:749-761`) and then removes the volume. I did not verify the overwrite against
  hard links, sparse files, or copy-on-write filesystems.
- `provider-agent/crates/agent-core/src/local_state.rs:103-107` defines `VolumeMount`, and `:217` adds
  `WorkloadRecord.volume_mounts`.
- `protocol/proto/openinfra/agent/v1/agent.proto`: `rpc DeleteVolume` at line 44, `DeployRequest.volumes` at
  line 135, and `message VolumeAttachment` at line 202.

Two facts follow from that code. First, today's block volumes are a Control Plane path: `cinder_volumes` is
Postgres-authoritative (migration 000021 header), and the Control Plane calls `DeleteVolume` (the
`agent.proto` comment at lines 33-44). Second, today's volumes have no replica. A volume's bytes live on
the one provider it was first attached to (ADR-034 §1).

**3. Storage capacity is advertised, not placed.** `protocol/proto/openinfra/shared/v1/shared.proto:41-42`
carries `storage_total_gb` and `storage_available_gb`. I did not verify how the Control Plane or the
resource market consumes them. No replica placement logic exists in `blockchain/pallets/resource-market`.

**4. Encryption primitives.**

- `control-plane/internal/eventlog/encryption.go:62-71` (`EncryptPayload`) is X25519 ECDH with AES-256-GCM.
  I grepped `control-plane` for callers outside `*_test.go` and found none. It is X25519-only, and per
  AGENTS.md and ADR-050 §2 it must not be reused for new stored encryption.
- A hybrid KEM exists. `control-plane/internal/hybridkem/hybridkem.go` provides `Encapsulate` (line 177)
  and `Seal` (line 303) for the X-Wing construction (ML-KEM-768 with X25519, HPKE base mode). The Rust
  mirror is `provider-agent/crates/agent-chain/src/hybridkem.rs` (module documentation, lines 1-16). The
  Agent's own X-Wing key is in `provider-agent/crates/agent-chain/src/encryption.rs`. This serves
  ADR-045 §3's workload-spec envelope, not stored blobs.

**5. The signed event log is not a data plane.** `control-plane/migrations/000024_event_log.sql` (ADR-039)
is an append-only, signed, per-subject-sequenced log on the single PostgreSQL instance. It replicates
events, not blobs or blocks, and it is not a storage gate.

**6. Accepted and proposed neighbours.** ADR-045 §4 (accepted) chooses untrusted mailboxes first for spec
delivery and names content-addressed storage as a later locator type. ADR-051 (Proposed, refs #344) sketches
a tenant key hierarchy and names "the volume and backup keys of #58 and #59." Because ADR-051 is not
accepted, this ADR does not rely on its key design. It states the requirement and lists the dependency
as an open question.

## Decision

The decision below is the design this gate permits, if accepted. It authorizes no implementation. Each
item that is a product or economic choice is listed under "Open questions for the accepting reviewer" with
a recommendation.

### 1. Scope and what acceptance lifts

- Acceptance lifts the `AGENTS.md:45` decentralized-storage prohibition for #58 (objects) and #59 (replicated
  volumes), and only for the mechanisms in §§2–6 below.
- It does not lift any prohibition on a database or a new storage engine. Storage nodes keep blobs in a
  content-addressed or block-addressed file layout on local disk. Any index a node or Portal keeps is a
  cache, reconstructible from pinned or replicated data (ADR-012 §4, ADR-043 §7).
- Remaining gates, which this ADR does not lift, are listed in §7.

### 2. Placement and classification (ADR-012 §3)

- **Object payloads** are the "content-addressed" class. Only **ciphertext** is content-addressed. A
  storage node holds and serves ciphertext whose identity is a SHA-256 digest of that ciphertext (or of its
  chunk tree). No plaintext and no key material ever enters the content-addressed layer.
- **Volume blocks** are the "replicated" class, holding ciphertext only.
- **Bucket indexes, object names, and volume metadata** are tenant-private. They are encrypted to the tenant
  and stored as content-addressed ciphertext. Only the tenant can read them.
- **On-chain**: only hashes, commitments, epochs, sequence numbers, and public identifiers. Never an object
  body, block, name, size class beyond padding (§5), key, or secret. This is the one-way rule of ADR-012 §3.

### 3. Confidentiality: client-side, tenant-held, post-quantum hybrid

- Every object and every volume is encrypted by the tenant's client before it leaves the tenant boundary.
  The storage node, the S3 Portal, and any mailbox or replica holder see ciphertext and size only.
- **Per-object and per-volume random DEKs.** Each object gets a fresh random 256-bit data key. Each volume
  gets one random 256-bit key, and each block is encrypted under it (§6). **Convergent encryption is
  prohibited**: identical plaintexts from two tenants must produce unrelated ciphertexts and identifiers,
  which is the defence against the cross-tenant correlation threat in ADR-012 §2.
- **Wrapping.** The DEK is wrapped to the tenant's own X-Wing public key (X25519 plus ML-KEM-768, the hybrid
  of ADR-050 §2, using the existing `hybridkem` HPKE base mode). The wrap is stored with the ciphertext.
  The provider's key is never a recipient, and no Control Plane, Portal, or mailbox key is a recipient.
- **Payload AEAD.** Payload encryption is an AEAD with a chunked construction, so that a large object is not
  buffered whole and each chunk is authenticated. The recommended primitive is ChaCha20-Poly1305, matching
  the HPKE suite already in code. The exact framing is an implementation-gate decision, and must be
  specified before code (see §7). Associated data binds each chunk to its object or volume identifier, its
  index, and (for volumes) its epoch and sequence, so a chunk cannot be swapped or replayed in another
  position.
- **Forbidden.** Any new stored encryption that is X25519-only (ADR-050 §2, AGENTS.md). `eventlog.EncryptPayload`
  must not be used. No NIST curve (ADR-048). No escrow or backdoor (ADR-012 §4).
- **Key hierarchy.** The tenant's X-Wing key and its custody come from a key-management decision that this
  ADR does not make (see open question 8).

### 4. Control Plane and Portal roles (ADR-043 §1–§3)

- **Tenant** signs every storage operation that changes state: bucket and volume creation, epoch assignment,
  deletion, and the manifest pointer (§5). Signing uses the tenant's own key. Under ADR-043 §3 the tenant
  signs its own scheduling request, and this ADR adds no exception.
- **Providers** register as storage nodes through their own Agent (ADR-043 K1 pattern). The Control Plane
  does not register them, approve them, or hold their keys.
- **Placement** is a decision any party can verify. Either a finalized on-chain deal (a remaining gate, §7)
  or a tenant-chosen set of providers committed on chain by hash. The Control Plane does not choose replicas.
- **S3 Portal.** The S3 API is a Portal function. It translates HTTP to the storage protocol and may cache.
  It may not hold tenant keys, sign for the tenant, or be the sole source of any bucket fact. It may withhold
  service, and that is detectable (§5, threat model). A tenant may bypass any Portal and talk to storage nodes
  directly.
- **Volume state** is owned by the tenant's signed epoch record on chain (§6). The Control Plane's
  `cinder_volumes` path (ADR-034) is unchanged for host-local volumes. The new replicated class does not
  route through it.

### 5. Object storage (#58)

**Supported S3 surface (first slice), explicit.** The S3 Portal implements these operations and no others:

- `PutObject` (single part, up to a stated maximum size; the maximum is an open question),
- `GetObject` (whole object; byte-range reads are recommended but optional, see open question 10),
- `HeadObject`, `DeleteObject`,
- `ListObjectsV2` with `prefix` and continuation tokens, bounded page size.

**Unsupported, failing explicitly.** Every other S3 operation returns an S3 `NotImplemented` error (HTTP 501),
with no silent success and no partial behaviour. This includes multipart upload, versioning, ACLs and bucket
policies, server-side encryption headers (SSE-S3, SSE-KMS, SSE-C), presigned URLs, object lock, lifecycle,
tagging, CORS, and website hosting. Each unsupported operation is listed in the compatibility document that
the implementing change must add, as the issue's acceptance criteria require.

**Semantics that diverge from S3, stated.**

- **ETag** is the hex SHA-256 of the ciphertext, not an MD5 of the plaintext. Clients that require
  `ETag == MD5(body)` are not supported.
- **Consistency.** A successful `PutObject` is durable under the replica rule in §5.2, and a `GetObject` after
  it reads the same ciphertext. Listings are eventually consistent with respect to the manifest pointer
  (§5.3).
- **Size.** Object size is visible to storage nodes. The padding rule is an open question (question 9).

**5.1 Storage and retention.** A storage node pins objects by ciphertext digest. Retention is proven, not
promised. Periodic possession challenges (a Merkle path over ciphertext chunks, selected by an unpredictable
seed) are issued by Network Validators (ADR-011) or by the tenant, not by a Control Plane. A node that cannot
answer a challenge for data it advertised is recorded as failing. A node claiming data it does not hold is
detectable by the next challenge. The proof scheme is a remaining gate (§7). The chain stores at most a root
hash and a challenge outcome, never ciphertext.

**5.2 Replicas for objects.** Each object is pinned by at least `r` independent storage nodes, where `r` is
an open question (recommendation: `r = 3`). A `PutObject` returns success only after `w` nodes acknowledge
holding the ciphertext (recommendation `w = 2`). Fewer than `w` acknowledgements is an explicit error.

**5.3 Manifest.** Each bucket has an encrypted manifest (names, object identifiers, sizes, and metadata,
encrypted to the tenant and stored as content-addressed ciphertext). The tenant signs a pointer to the current
manifest root with a monotonic sequence number. A replayed older pointer is rejected by sequence, using the
pattern of ADR-012 §4. A Portal that serves an older manifest is detectable because the sequence is signed by
the tenant.

**5.4 Gateway trust.** Every chunk is verified against its digest and its AEAD tag before the client uses it.
A Portal that serves different bytes produces a digest mismatch, reported as an error, not as a silent
substitute. A Portal that cannot reach any pinning node returns `503 ServiceUnavailable`. It never returns an
empty listing, a fake 404, or a success for an object it could not read (ADR-012 §4, explicit-error rule).

**5.5 Erasure.** Erasure destroys the object's wrapped DEK and its manifest entry (key destruction). Storage
nodes may keep the ciphertext indefinitely, and this residual is documented to the tenant before first use.

### 6. Replicated block volumes (#59)

**Relationship to ADR-034.** The replicated volume is a new class. Host-local Docker named volumes from ADR-034
are unchanged, remain operable as the rollback path (ADR-012 §7), and are not migrated automatically. ADR-034
§1 and §8 already deferred network-attached and replicated volumes, and this ADR takes that deferred work up.

**6.1 Unit and encryption.** A volume is a sequence of fixed-size blocks (recommendation: 4 KiB, matching the
guest filesystem page). Each block is AEAD-encrypted under the volume's DEK. Associated data binds the volume
identifier, block index, epoch, and per-epoch sequence number (§3). A replica holder learns ciphertext and
block count only. Block-level access patterns are visible to replica holders; this residual is named in the
threat model.

**6.2 Single writer per epoch, assigned by the chain.** A volume has a monotonic **epoch**. Each epoch's writer
is assigned by a finalized, tenant-signed record on chain. Two writers can never hold the same epoch, because
epoch assignment is a finalized chain event. Within an epoch, writes carry a monotonic sequence number.

**6.3 Fencing.** A replica accepts a write only for the current epoch it has verified against finalized chain
state. It rejects writes for any lower epoch. A replica that cannot verify finalized chain state refuses new
epochs and refuses writes (fail-closed). This is the chain-as-tiebreaker rule of ADR-012 §4. Wall-clock time
is never used to order writes.

**6.4 Durability rule.** A write is acknowledged only after `w` replicas hold it. The stated invariant is:
no acknowledged write is lost while at least `w` replicas that hold it survive, and no write is acknowledged
while fewer than `w` replicas can hold it. A numeric durability target is an open question (question 2). The
invariant is stated now so an implementation cannot silently accept reduced durability.

**6.5 Refusal, not silent degradation.** When fewer than `w` replicas are reachable, or the writer cannot
confirm its epoch on chain, the volume enters an explicit **read-only** state and reports it. Writes are
refused with an error. The state is visible to the tenant and to any witness (ADR-039 §9 pattern).

**6.6 Checkpoints and corruption.** At a stated interval, the writer commits a Merkle root over the volume's
ciphertext blocks to chain (a hash only). Replicas scrub against the latest checkpoint root. A mismatch marks
the replica corrupt. A corrupt or lost replica is re-replicated from a verified copy within a bound, which is
an open question (question 4). AEAD verification at read catches silent bit rot on any single block, and
the scrub catches what a read does not reach.

**6.7 Replica independence.** Independence is defined as: (a) distinct on-chain `provider_id`, **enforced**
at placement (a hard rule); and (b) distinct declared availability zone (ADR-026), where declared, **checked**
by validators and not trusted from the declaration. Two providers controlled by one operator are not detected.
That is the accepted gap of ADR-012 §2, and it is not solved here.

**6.8 Attachment and migration (#62).** The ordering constraints for a migrating workload are:

1. A tenant-signed epoch bump to the new writer's epoch is finalized on chain. This fences the old writer.
2. Only after that finalization may the new workload's Agent mount the volume.
3. The old writer's late writes are rejected by the replicas (§6.3) and are not acknowledged to any workload.
4. The new writer acknowledges no write before its own epoch is finalized.

This ADR does not design when a writer is declared dead. That is #62's failure-detection scope and needs its
own gate (§7). Until it exists, a migration can be started only by the tenant, not automatically.

**6.9 Presentation to the workload (unresolved).** A replicated volume must present to a container as a block
device or a mount, but the existing runtime forbids that without a capability change. `AGENTS.md` and
ADR-034 §6 require `cap_drop: ["ALL"]` and `no-new-privileges`, and a host-level block or FUSE device needs
privileges. The mechanism is not decided here and is a remaining gate (§7). An implementation must not weaken
the Docker baseline to reach it.

**6.10 Erasure.** Erasure destroys the volume's DEK. Replica holders may keep ciphertext, and this is
documented to the tenant. This matches ADR-012 §4's key-destruction rule for replicated ciphertext.

### 7. Remaining gates (not lifted by this ADR)

Each item below needs its own accepted ADR before implementation, under ADR-012 §6 and ADR-043 §5:

- **G1. Storage-node protocol and placement or deal state.** Any new on-chain storage state, pallet, or
  extrinsic. This is a component boundary change.
- **G2. Retention-proof scheme** (§5.1) and its verification, including the on-chain cost under ADR-046.
- **G3. Tenant key hierarchy and custody** (§3). Either accept ADR-051's design or replace it.
- **G4. Replicated-volume write protocol and fencing wire format** (§6.2–6.5). The consensus-adjacent part
  of #59 lives here, with its own proto consumer analysis.
- **G5. Workload presentation of a replicated volume** (§6.9). A change to runtime capabilities.
- **G6. Failure detection and migration for writers** (#62), which §6.8 depends on.
- **G7. Storage payments and escrow** (ADR-029 follow-up, ADR-046 fee model).
- **G8. Any new `protocol/proto` surface** for S3 or volume operations, with full consumer analysis. This
  ADR changes no proto file.

### 8. Acceptance against the kill test (ADR-043 §2)

| Row | Requirement for #58/#59 |
|---|---|
| K1 provider join | A storage node joins through its own Agent, with no Control Plane registration. |
| K2 tenant submission | A tenant with a wallet and a chain node creates buckets and volumes, and funds them, without a Portal. |
| K3 scheduling | Placement is a verifiable deal or a committed tenant choice (G1). No Control Plane decides it. |
| K4 deployment | A storage node acts on its finalized assignment, not on a Control Plane push. |
| K5 running and stop | A tenant detaches or deletes its own volume by signed epoch record (§6.2). |
| K6 availability and rewards | Possession and scrub results are attributable, and validators measure them (G2). |
| K7 settlement | Storage payment settles from escrow only on passed proofs (G7). |
| K8 private networking | Replica peers authenticate with on-chain-registered keys, not CP-issued peer keys (ADR-043 §3 transport row). This depends on the mesh gate (ADR-020). |
| K9 observation | Any party can reconstruct a bucket or volume state from the chain, the signed manifest pointer, and the replicas. |

The design passes K1–K9 on paper only. Stage 0 host-local volumes (§2) remain Control-Plane-dependent, as
they are today, and are not counted as passing K5 or K9 for this class.

## Threat model

New exposure beyond ADR-012 §2 and ADR-043's threat model:

| Threat | Effect | Mitigation direction |
|---|---|---|
| Storage node silently loses data | Object or block unavailable | Possession challenges (§5.1), scrub against checkpoint (§6.6), re-replication, `r`/`w` quorum |
| Storage node claims data it does not hold | Phantom retention | Challenge fails; validators record it (G2) |
| Replica holder reads contents | Confidentiality loss | Ciphertext only; hybrid-wrapped DEK; no provider or Portal recipient (§3) |
| Cross-tenant correlation by identical content | Linking tenants | Random per-object DEK; no convergent encryption (§3) |
| Access-pattern correlation at block level | Replica learns which blocks change | Named residual for #59 (§6.1); padding for objects (open question 9) |
| Size and timing leakage to nodes and Portal | Object size and request rate visible | Padding (question 9); documented as residual |
| S3 Portal serves different bytes | Silent substitution | Digest and AEAD check at the client; explicit error (§5.4) |
| S3 Portal serves an old manifest | Stale listing or rollback | Tenant-signed sequence on the manifest pointer (§5.3) |
| S3 Portal withholds service | Availability loss | Explicit 503; direct access to storage nodes (§4) |
| Stale writer after migration | Lost or corrupted writes | Epoch fencing on chain; replica rejection (§6.2–6.3, §6.8) |
| Split brain under partition | Two divergent histories | Single epoch per writer; fail-closed without chain access (§6.3, §6.5) |
| Chain unreachable during write | Write accepted at reduced durability | Read-only state; explicit refusal (§6.5) |
| Harvest-now, decrypt-later | Stored ciphertext decrypted later | Hybrid X-Wing wrap, never X25519-only (§3) |
| Tenant key loss | Permanent data loss | No escrow (ADR-012 §4); documented to tenant |
| Erasure residual | Ciphertext kept after key destruction | Key destruction is the erasure; residual documented (§5.5, §6.10) |
| Spam of storage requests | Capacity exhausted | Fee and deposit gate (ADR-046, G7) |
| Plaintext in on-chain state | Irreversible leak | One-way rule: only hashes and commitments (ADR-012 §3) |
| Same operator controls many providers | Replica independence is illusory | Accepted gap (ADR-012 §2); §6.7 states what is and is not enforced |

## Tests required

A future implementation must pass the following before any stage exit. Each test name is a requirement,
not a suggestion.

**Objects (#58).**

1. `put_get_delete_round_trip`: plaintext in, same plaintext out, after `DeleteObject` the object is absent.
2. `storage_node_silent_loss_detected`: a node that drops an object is caught by a possession challenge.
3. `storage_node_claims_unheld_data`: a node that advertises data it does not hold fails the next challenge.
4. `unavailable_pinset_is_explicit_error`: with no reachable pinning node, `GetObject` returns 503, never an
   empty body, empty listing, or 404.
5. `erasure_by_key_destruction`: after destroying the wrapped DEK, `GetObject` fails and the failure is explicit.
6. `partitioned_portal`: a client whose Portal is partitioned gets an explicit error and can recover through a
   second Portal or direct access.
7. `storage_node_sees_ciphertext_only`: a byte-level assertion that no plaintext, no name, and no key material
   appears in any storage-node write.
8. `hybrid_wrap_rejects_tampered_share`: altering either the X25519 or the ML-KEM-768 share makes unwrap fail
   (ADR-050 test 3 pattern).
9. `no_x25519_only_stored_encryption`: a test that enumerates stored-encryption constructors and fails on any
   that is not hybrid. It must reject `eventlog.EncryptPayload` for this path.
10. `no_convergent_encryption`: two tenants storing identical plaintext produce unrelated ciphertext digests.
11. `replayed_manifest_pointer_rejected`: an older signed sequence is refused.
12. `unsupported_operation_is_501`: each operation outside §5's list returns `NotImplemented`, with no partial effect.
13. `etag_is_ciphertext_digest`: the ETag returned equals the documented digest, and the divergence is in the
    compatibility document.
14. `control_plane_down`: with the Control Plane process stopped, put, get, delete, and list all work through
    a Portal or direct access.

**Volumes (#59).**

15. `normal_read_write`: writes are visible to subsequent reads in the same epoch.
16. `single_replica_loss`, 17. `multiple_replica_loss` (up to `r − 1`): data remains readable and re-replicates.
18. `silent_corruption_detected`: a flipped bit in a replica is caught by AEAD at read or by scrub, and the
    replica is marked corrupt.
19. `partition_with_concurrent_writers`: two writers in a partition; only the epoch finalized on chain is
    accepted; the other is rejected by replicas.
20. `write_refused_below_quorum`: with fewer than `w` replicas reachable, writes return an explicit error and
    the volume reports read-only.
21. `chain_unreachable_fails_closed`: a replica without finalized chain state refuses new epochs and writes.
22. `re_replication_under_churn`: repeated node departure and arrival keeps `r` replicas within the stated bound.
23. `reattachment_after_migration`: the order in §6.8 holds. The new writer's first write follows finalization of
    its epoch, and the old writer's later writes are rejected.
24. `independence_enforced`: placing two replicas on one `provider_id` is refused at placement.
25. `replica_sees_ciphertext_only`: the same byte-level assertion as test 7, for blocks.
26. `volume_erasure_by_key_destruction`: as test 5, for volumes.

**Common.**

27. `no_database_added`: the implementation adds no database engine (ADR-024 and ADR-039 rules).
28. `docker_baseline_intact`: `cap_drop: ALL` and `no-new-privileges` remain set for any workload that mounts a
    replicated volume (§6.9).
29. `host_local_volumes_unchanged`: ADR-034 volume tests still pass unmodified (rollback path).

## Out of scope

- Any implementation, code, proto change, migration, or compose change. This ADR is documentation only.
- The remaining gates G1–G8 (§7).
- Multipart upload, versioning, and the other unsupported S3 operations (§5).
- Presigned URLs and any third-party S3-compatible key-signing scheme beyond what G3 decides.
- Erasure of ciphertext already held by third parties (ADR-037 §7's residual applies in the same way).
- Replacing ADR-034's host-local volumes, or migrating them to the replicated class.
- Snapshots, resize, and cross-project sharing of replicated volumes.
- Attaching replicated volumes to VM workloads (ADR-034 §5, §8).
- Token economics, pricing, and the choice of payment asset (G7).
- Operator-level collusion across provider identities (ADR-012 §2, ADR-043 §8).

## Consequences

- `AGENTS.md:45` should, on acceptance, cite ADR-055 for #58 and #59 instead of the unfulfilled ADR-021
  reservation. This edit is not made here (ADR-037's acceptance pattern).
- ADR-012 §6's storage cell should be updated to point at ADR-055 at acceptance, as ADR-037 did for its own
  slice. Also not made here.
- No code, proto, migration, compose file, or runtime change follows from this ADR alone.
- ADR-034's host-local volumes stay as they are, operable as the rollback path. Their Control-Plane dependence
  is noted and is not extended by this design.
- A new, tenant-private, ciphertext-only data class now has its design: objects and replicated blocks. ADR-012
  §4's erasure rule applies to it by key destruction.
- The one-way rule (ADR-012 §3) is reinforced: no object, block, name or key reaches the chain.
- The design depends on a tenant key hierarchy that is not yet accepted (G3, question 8). That is the most
  consequential dependency.

## Decisions (accepted 2026-12-18)

- Q8 (tenant key custody): ADR-051 is accepted first, and the tenant key hierarchy it defines is used before any implementation of §3. Reason: without a custody design the encryption requirement has no key.
- Q13 (order of #58 and #59): ship #58 (objects) first. #59 waits for the fencing design in gate G4. Reason: objects are immutable and simpler to verify.
- Q14 (migration of ADR-034 volumes): no automatic migration. A tenant who wants replicated volumes creates a new one and copies the data. Reason: a migration path would need its own gate.
- Provider plaintext visibility (not a numbered question): the provider can see the plaintext of this data during the lease until Stage 4 TEE work (ADR-022, #60). Accepted, and to be stated in user-facing documentation. Reason: no current design can prevent it.

## Open questions for the accepting reviewer

1. **Replication factor and write quorum.** Recommendation: `r = 3`, `w = 2` for both objects and volumes.
   This tolerates one replica loss with writes still accepted, and matches the quorum shape of ADR-039's
   witness model. Larger `r` multiplies storage cost by `r` (ADR-012 §7).
2. **Numeric durability target.** Recommendation: state no number now. Adopt the invariant in §6.4 and
   measure durability on the local testnet before setting a target. A number chosen without measurement is
   the aspiration the issue forbids.
3. **Independence definition.** Recommendation: a hard rule for distinct `provider_id` (§6.7), and a checked,
   not trusted, availability zone (ADR-026). Defer ASN or network-path independence to a later ADR, since no
   validator can check it yet.
4. **Re-replication bound.** Recommendation: express the bound in finalized blocks, not wall-clock time, and
   set the number after measuring block time on the local testnet. Wall-clock time must not order writes
   (ADR-012 §4), but an SLO duration may be expressed in blocks.
5. **Storage economics.** Recommendation: the tenant escrows payment per GiB-month (ADR-029 escrow). Payment
   releases only on passed possession challenges, so a node that cannot prove retention earns nothing. This
   is G7 and needs its own ADR.
6. **Proof scheme.** Recommendation: periodic Merkle-path challenges over ciphertext, issued by Network
   Validators (ADR-011), with only a root and an outcome on chain. Verification stays off chain, attested by
   validators. Defer the scheme to G2.
7. **Pinning redundancy.** Recommendation: no third-party pinning service is required for acceptance. Redundancy
   comes from `r` independent storage nodes, which is the decentralized answer. An external pinning service
   would be a new trusted party and should not be added to the acceptance path.
9. **Padding.** Recommendation: pad object sizes to the next power of two, up to a stated maximum, so that
   storage nodes learn a size class rather than an exact size. Block-level access patterns (§6.1) stay
   visible; oblivious access is out of scope.
10. **Byte-range reads.** Recommendation: defer range reads to a second slice. Whole-object `GetObject` is
    simpler to verify against a single digest, and range reads need per-chunk verification to be as strict.
11. **Maximum object size and part size.** Recommendation: a first-slice maximum set by measurement, not a
    guess, with a clear 4xx error above it. Multipart stays unsupported (§5) until this is settled.
12. **Replicated-volume presentation.** Recommendation: decide the mechanism in G5 before G4. Presenting a
    block device from a container is the riskiest change in this ADR and changes the Docker baseline, so it
    needs its own review.
15. **Bucket manifest pointer on chain or in a mailbox.** Recommendation: the pointer's sequence and root hash
    go on chain, because the chain is the replay-safe tiebreaker (ADR-012 §4). The pointer body stays
    off chain. Confirm this against the ADR-046 cost of each update.

## Verification

Read in full: `AGENTS.md`; `docs/adr/012-decentralization-roadmap-and-trust-boundaries.md`;
`docs/adr/043-control-plane-optional-end-state.md`; `docs/adr/037-content-addressed-frontend-distribution.md`;
`docs/adr/034-cinder-block-storage.md`; `docs/adr/039-replicated-off-chain-data-plane.md`. Read in part:
`docs/adr/050-post-quantum-hybrid-signatures.md` (§§1–2, Status, the library-support section);
`docs/adr/048-no-nist-p256.md` (Status and §§1–2); `docs/adr/051-tenant-secrets-and-key-management.md`
(Status, §2 key hierarchy, the stored-encryption findings); `docs/adr/046-transaction-fees-and-anti-spam.md`
(Status and section headings, for style and the fee gate); `docs/adr/045-*.md` (section headings and §4).
ADR-044 and ADR-045 Amendment 1 were not read in full.

Issue text read with `gh api` for #58 and #59, both in full.

Code checked by reading the lines cited above:
`control-plane/migrations/000021_cinder_volumes.sql` (header, `encrypted` at line 72);
`control-plane/migrations/000024_event_log.sql` (header);
`control-plane/internal/openstackapi/cinder/postgres.go` (`AttachVolume` at 155-161);
`provider-agent/crates/agent-executor/src/lib.rs` (lines 82, 186-187, 503-535, 665-683, 707-737, 749-761);
`provider-agent/crates/agent-core/src/local_state.rs` (103-107, 217);
`protocol/proto/openinfra/agent/v1/agent.proto` (33-44, 114-135, 195-205, 357-368);
`protocol/proto/openinfra/shared/v1/shared.proto` (41-42);
`control-plane/internal/eventlog/encryption.go` (62-75, and a grep for callers, none found outside tests);
`control-plane/internal/hybridkem/hybridkem.go` (grep of function lines 107-303);
`provider-agent/crates/agent-chain/src/hybridkem.rs` (module header);
`provider-agent/crates/agent-chain/src/encryption.rs` (module header);
`control-plane/internal/frontendrelease/build.go` (17-48) and `frontendrelease.go` (1-12);
`deployments/docker-compose.yml` (109-112);
`AGENTS.md` (line 45).

Searches run: `S3`, `swift`, `ipfs`, `kubo` across `control-plane/internal`, `provider-agent/crates` and
`blockchain/pallets`; `volume`, `cinder`, `storage`, `object`, `replica` across `provider-agent/`,
`control-plane/`, and `blockchain/`; `EncryptPayload|DecryptPayload` outside tests.

**Not verified.**

- Whether `storage_total_gb` / `storage_available_gb` are consumed anywhere (§2.3).
- Whether any code path sets `cinder_volumes.encrypted` to true. None was found, but I did not read every file
  in `control-plane/internal/openstackapi/cinder/`.
- The full behaviour of `overwrite_directory_contents` (lib.rs:749-761) under hard links, sparse files, and
  copy-on-write filesystems.
- `control-plane/internal/dashboard/wellknown.go`, which the search matched on `object`. Not relevant to storage
  and not read.
- Open pull requests and branches for competing ADR numbers `052`–`054`.
- Whether any runtime or test exercises `hybridkem` for stored data. It is used for the spec envelope only, as far
  as I read.
- Any measurement of block time, storage cost, or the durability numbers in §6.4 and open question 2. None were
  measured, and none are claimed.
- No build or test was run. This is a docs-only change, so `make fmt`, `make lint`, and `make test` were not
  executed.

Refs #58, Refs #59. Related: ADR-012 (§3 data classification, §4 guarantees, §6 gate table, §7 rollback),
ADR-043 (§2 kill test, §1 Portal, §3 destination table, §5 gates), ADR-037 (§12 slice scope left open for
#58/#59), ADR-034 (host-local volumes, the rollback path), ADR-039 (event log and witness model, reused for
the checkpoint and read-only reporting), ADR-050 (hybrid signatures and KEM stage 0), ADR-048 (NIST ban),
ADR-051 (Proposed tenant key hierarchy, a dependency), ADR-045 (mailboxes and the content-addressed locator
note), ADR-046 (fee gate), ADR-011 (validators as challengers), ADR-026 (availability zones).

## Amendment 1: multipart upload and byte ranges on the S3 gateway (Accepted 2026-12-21, decided by the coordinator under Florian's delegation)

Status: Accepted 2026-12-21. Decided by the coordinator under Florian's delegation for technical ADRs
(Florian's "Oui", 2026-12-21 22:14 UTC). Florian's money, security and project-goal decisions are not
covered by this delegation.

**Context.** At their default settings AWS clients switch to multipart upload and to ranged downloads above
8 MiB, the AWS CLI 2 sends a chunked body with a trailing checksum even for a few bytes, and `aws s3 ls`
lists buckets, then one level of keys. §5 answered `501` to all of these. A store that fails with the default settings of every AWS client is not usable.

This amends §5 and settles open questions 10 and 11, for the gateway of
[ADR-068](068-storage-nodes-and-encrypted-objects.md) §8. Nodes, the object format, the index and the
manifest do not change.

**Decision.**

1. **Operations added:** `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`,
   `AbortMultipartUpload`. `ListParts`, `ListMultipartUploads` and `UploadPartCopy` still answer `501`.
   `ListObjectsV2` also takes the delimiter `/` and answers `CommonPrefixes`, paged together with the keys,
   so that `aws s3 ls s3://bucket/` works; any other delimiter answers `501`. `ListBuckets` names the buckets
   something was put in, so that a bare `aws s3 ls` works.
2. **Parts stay on the tenant's machine until completion, encrypted.** Each is sealed in the format of
   ADR-068 §4 under its own random key, wrapped to the tenant's secrets root, in a `0700` directory beside
   the bucket indexes (files `0600`). An unfinished upload survives a restart of the gateway, and no node
   learns of it. At completion the parts are joined into **one ordinary object**: nodes and the index see
   nothing of the parts.
3. **Each part is checked at completion.** The part's `ETag` is the SHA-256 of its plaintext; completion
   requires it and verifies it over what is read back, along with any checksum the client lists and
   `x-amz-mp-object-size`. A refused or failed completion stores nothing and keeps the parts. The object's
   `ETag` is its `blob_id`, without S3's `-<count>` suffix.
4. **Bounds.** The parts of one upload add up to at most 256 MiB (the object limit). At most 64 uploads are
   open. The parts of all of them take at most 1 GiB on disk, where a part is padded as an object is. A part
   is refused unless the free disk holds the parts arriving, then the object the completion writes, plus
   256 MiB. Part numbers are 1 to 10000. An upload untouched for 24 hours is removed, when the gateway starts
   or when an upload is created. S3's 5 MiB minimum part size is not enforced.
5. **Byte ranges.** `GetObject` serves one range (`bytes=a-b`, `a-`, `-n`) with `206`, and honours
   `If-Match` with `412`. Only the leaves of the range are fetched, each with `ChallengeBlob`, and each is
   verified by its path against `blob_id` and by its AEAD tag; the whole range is verified before the first
   byte of the answer. Several ranges, and `Range` on `HeadObject`, answer `501`. At most 4 downloads hold a
   node connection at once, below the node's limit of 8 per storage key.
6. **Chunked bodies.** `aws-chunked` with `STREAMING-UNSIGNED-PAYLOAD-TRAILER` is decoded, and its length and
   trailing checksum are verified. The signed chunked forms still answer `501`. The limit of ADR-068 §8 on
   unsigned bodies applies.
7. **A long completion.** After 10 seconds the gateway answers `200` with blank lines while it stores the
   object, then puts the result or the error in the body, as S3 does.

**Kill test (ADR-043 §2).** Unchanged: all of this happens in the gateway, and nothing new depends on the
Control Plane.

**What is left.**

- The parts are readable by whoever holds both the upload directory and the secrets root, who can read the
  objects too. Their number and sizes are visible on disk.
- A download's plaintext still passes through a private temporary directory (ADR-068 §8), now for ranges too.
- If the answer to a completion is lost after the object is stored, the client's retry is answered
  `NoSuchUpload`.
- One gateway per bucket directory: a second one would remove what the first has not finished writing.

**Tests** (added to the list above): `parts_wait_encrypted_and_survive_a_restart`,
`completion_refuses_a_changed_or_unlisted_part`, `abort_leaves_nothing`, `unfinished_uploads_are_bounded`,
`a_range_is_verified_leaf_by_leaf`, `a_chunked_body_that_does_not_match_is_not_stored`.
