# ADR-077: Image layers through the tenant's object storage (ADR-052 Stage 3, first part)

## Status

Accepted. The transport was chosen by Florian on a card answer on 2026-12-21 (option A, the local OCI
mirror). The size limit and the field number were decided by the coordinator under Florian's delegation
of 2026-12-21, with the recommended options. It authorizes slice L0 only (section 6). Refs #345, Refs #58.

**Numbering note.** `073` to `076` are taken (`073`, `075` on `main`; `074` by ADR-074; `076` by the open
PR #503). `077` was the next free number when this was written.

## Context

ADR-052 (accepted 2026-12-18, see its Decisions) makes the image digest the identity of a workload, and it
says an Agent must be able to deploy with no central registry reachable (#345 acceptance criterion 1). Its
Stage 0 (PR #464) and Stage 1 and 2 (signature checks) are about verifying bytes. None of them says where
the bytes come from. Today the Agent pulls by digest from whatever registry the spec names, which is a
central registry in practice.

ADR-052 Stage 3 covers "mirror and peer sources" and needs a separate transport ADR (its open question 9).
This ADR settles the part that does not need a peer-to-peer transport: **layers stored as tenant-owned
objects on storage nodes, fetched by digest, and verified before use**. Peer discovery and any
peer-to-peer transport stay in the separate transport ADR.

What exists and is accepted:

- **ADR-068** (accepted, PR #453): storage nodes run inside the Provider Agent (slice 1, #471), a Go
  client `tenantobjects` with `Put`/`Get` (slice 2, PR #488), and an S3 gateway (slice 3, local). Three
  copies on distinct accounts, quorum two, one index file per tenant, and a **maximum object size of
  256 MiB**. ADR-068 authorizes slices 1 to 3 only.
- **ADR-074** (proposed): a sealed bucket manifest and a pallet pointer. Not accepted.
- **ADR-055** (accepted, direction only): gates G1 to G8 apply before any code beyond ADR-068.

What is missing for images:

- The Agent never reads from a storage node. Its executor passes an image reference to Docker.
- Docker cannot pull from a storage node. It only pulls over the OCI distribution API.

## Decision

### 1. A layer is a tenant-owned object, named by its digest

- Each layer of an image is one logical blob, identified by its OCI layer digest (`sha256:<hex>`).
- The layer's bytes are stored with `tenantobjects.Put`, on the nodes the **tenant chooses**, under a
  name derived from the digest. A layer belongs to exactly one tenant. Nothing is shared between
  tenants, and no public directory exists. This is ADR-052 Decision Q2 (tenant-only publication) and Q3
  (no trust root beyond the tenant), carried over unchanged.
- The manifest's own bytes are stored as one object, `manifests/<manifest-hex>`, on the same nodes as the
  layers and by the same `tenantobjects.Put`. The push writes the manifest only after its layers are stored,
  and a failed manifest upload means no list and no part is published. The part names the manifest's object
  next to the layers', so the Agent reads the manifest by its digest, from the same nodes, with the same grant.
  The Agent checks the bytes against the digest, as it does for a layer.
- The image's manifest digest and the list of its layer digests go into the tenant's spec. The spec is
  committed by `spec_hash` (ADR-045 §2), so the Agent knows which layers the tenant meant.

### 2. Large layers are split

- ADR-068 caps one object at 256 MiB. A layer larger than that is stored as an ordered list of objects,
  `<layer-digest>.part-<n>`. The layer's digest is over the reassembled bytes, not over the parts.
- The Agent reassembles the parts into a temporary file, hashes it, and accepts it only when the hash is
  the layer digest. A mismatch discards the file. This is ADR-052 §3 step 4 (content check).

### 3. Docker gets the layers from a local OCI mirror in the Agent

Docker must still find the image by its digest, so the Stage 0 local check (`RepoDigests` must carry the
pinned digest, ADR-052 §3 step 5) keeps working unchanged. That check fails for an image loaded with
`docker load`, because a loaded image has no repository digest. So this ADR does **not** use `docker load`.

Instead, the Agent serves the OCI distribution API on a loopback address it owns, backed by the verified
layer store. Docker pulls `127.0.0.1:<port>/<repo>@sha256:<manifest>` by digest. Docker then verifies
each blob's digest itself, which is a second check on the content.

- The mirror listens on loopback only. The Agent's other listeners are not changed.
- It serves only digests named in a deploy the Agent has accepted, and only for the lease's duration.
- A layer that is missing from every configured node fails the deploy with a distinct error. It never
  falls back to a public registry for a digest it cannot verify.

**Reading the nodes.** The Agent reads a layer's blobs with a read grant the tenant signed for this lease
([ADR-068 Amendment 1](068-storage-nodes-and-encrypted-objects.md#amendment-1-a-read-grant-for-an-agent-that-runs-a-tenants-image-accepted-2026-12-22-by-the-repository-owner),
accepted 2026-12-22). The layers' data keys travel in a sealed part of the spec that the Agent consumes and
never mounts.

### 4. What is settled here, so the owner decides once

| Question (ADR-052) | Settled by this ADR |
|---|---|
| Q1 who pays for storage | Tenant-operated nodes only, with no payment in the first version. Paid third-party storage is G7. |
| Q2 who may publish | The tenant only. Unchanged. |
| Q3 trust roots | None beyond the tenant's own signature (ADR-052 Stage 2 policy). Unchanged. |
| Q5 private layers | Each layer is encrypted with the ADR-068 seal under the tenant's root, so a storage node holds ciphertext only. No new layer encryption scheme. |
| Q6 maximum size and cache | Maximum image size is a provider setting. Default: 16 GiB total. The cache holds only digests still referenced by a live lease, evicted least recently used. |
| Q9 transport | Direct connections to the chosen storage nodes, authenticated by their node keys (ADR-068 §3). Peer-to-peer is not in this ADR. |

### 5. Gates before code

| Gate | Needed for this ADR? | Why |
|---|---|---|
| G1 storage-node protocol and deal state | **Not for tenant-run nodes.** The node set is in the tenant's spec, so no on-chain placement is needed. Needed before any paid or third-party node. | Layer placement is a tenant choice committed by `spec_hash`. |
| G2 retention proof | **Not for tenant-run nodes.** Needed before payment or validator rewards. | A tenant checks its own copies with `Audit`. |
| G3 tenant key custody | **Partly.** Reuses ADR-068's root and seal. A new key-rotation or recovery rule for layers is still needed. | Layer keys derive from the same root as objects. |
| G4 replicated write and fencing | No. Layers are immutable. | Layers are written once, by digest. |
| G5 workload presentation of a volume | No. Nothing new is attached to the workload. | The mirror is local to the Agent. |
| G6 writer failure and migration | No. | No writer is involved. |
| G7 payments and escrow | Only for paid nodes. | Excluded from the first version. |
| G8 new `protocol/proto` surface | **Yes, one field.** A layer locator in the spec (layer digests and node addresses) is new spec content. It takes DeployRequest field 17, because field 16 is taken by #520. The mirror is HTTP, not proto. | Fields 13 to 15 are in use (see project memory). |

So after this ADR, the open gates for this slice are: G8 for one field, G3 for rotation and recovery, and G2
and G7 only if a paid node is ever allowed. None of them blocks the tenant-run case.

### 6. Stages

| Stage | Scope | Gate |
|---|---|---|
| L0 | Agent loopback mirror serving digests from the local layer store. No storage node yet. Tests with a fake store. | This ADR accepted. |
| L1 | Layer store backed by `tenantobjects`: put, split, reassemble, verify. | ADR-068 slices 2 and 3 on `main`. |
| L2 | Deploy path: spec locator (field 17), fetch, verify, mirror, then `create` by digest. Stage 0 check stays on. | G8 field decided; L1 passing on a three-node test network. |
| L3 | Peer and mirror sources, behind a flag. | Separate transport ADR (ADR-052 open question 9). |

**Rollback.** Each stage keeps the previous one operable. Turning a stage off returns to direct pull by
digest, which Stage 0 already verifies. It never switches to an unverified pull.

### 5a. Gate status on paper, after acceptance

What is closed without code, and what still needs a choice:

| Gate | Status | Basis |
|---|---|---|
| G1 | **Closed for tenant-run nodes.** | The node set sits in the tenant's spec, so no on-chain placement state is needed. Still open for any paid or third-party node. |
| G2 | **Closed for tenant-run nodes.** | The tenant checks its own copies with `Audit`. Still open before payment or rewards. |
| G3 | **Open, one choice.** Layer keys reuse the ADR-068 seal under the tenant root, so no new scheme. Rotation and recovery for layer keys still need a rule. | Owner or coordinator decision needed. |
| G4 | Closed. Layers are immutable. | No write protocol involved. |
| G5 | Closed. Nothing is attached to the workload. | The mirror is local to the Agent. |
| G6 | Closed. No writer is involved. | None. |
| G7 | Closed for tenant-run nodes. | No payment in this design. |
| G8 | **Open, analysis written here.** | See the consumer analysis below. |

**G8 consumer analysis for `DeployRequest` field 17 (layer locator).** Consumers of `DeployRequest`:
the Go tenant client's spec builder (`pkg/tenantclient`, which builds the sealed spec and so the
`spec_hash`); the Rust deploy handler in `agent-api`; the executor's request validation and its test
literals in `agent-executor` (`lib.rs`, `vm/mod.rs`); `agent-api`'s spec delivery, which overwrites
`lease_id` and `lease_end` from the chain. The Control Plane's orchestrator builds container
`DeployRequest`s without a locator, so it keeps today's bytes. The field is a `repeated` message, so an
empty value encodes to nothing and every unsigned or unlocated spec keeps its `spec_hash`. Buf breaking
must pass, and the golden tests from ADR-052 (fields 13 to 15) are extended to pin field 17 as absent.

## Threat model

| Adversary | Attack | Mitigation | Residual risk |
|---|---|---|---|
| Storage node | Returns altered bytes for a layer | Layer digest check (§2), then Docker's own digest check (§3) | Withholding only: the deploy fails explicitly |
| Storage node | Reads layers | Ciphertext only, ADR-068 seal (§4 Q5) | Traffic metadata: node and timing |
| Mirror caller on the host | Pulls a digest not in a live lease | The mirror serves only accepted digests (§3) | A local root user can read the mirror. The host is trusted in ADR-052 |
| Lease holder | Fills the cache | Per-node quota and LRU eviction (§4 Q6) | Quota exhaustion on that node |
| Wrong tenant | Reads another tenant's layer | Layers are per tenant, under the tenant's root (§1) | None within the design |

## Tests required (before L2)

1. A layer whose stored bytes do not match its digest is refused, the temporary file is removed, and no
   container is created.
2. A layer over 256 MiB is split, reassembled and verified; a missing part fails explicitly.
3. The mirror serves only digests named in an accepted lease, and refuses others.
4. With no storage node reachable and the public registry blocked, a deploy whose layers are stored on
   one reachable node succeeds (#345 acceptance criterion 1). With no node holding the layer, it fails
   with a distinct error.
5. A layer loaded into the local store under the wrong digest is refused by the Stage 0 check.
6. With L2 off, the Agent behaves as before this ADR.

## Out of scope

- Peer-to-peer transport and peer discovery (ADR-052 Stage 3, its own ADR).
- Paid or third-party storage (G2, G7).
- Any change to the chain runtime. This ADR needs no `spec_version` bump in L0 or L1.

## Decisions for the owner

1. **How does Docker get the layers?** Option A was picked on Florian's card answer on 2026-12-21. Option B is simpler but weakens the Stage 0 check.
   - **A. Local OCI mirror in the Agent (recommended).** Keeps the digest check strict. Adds one loopback listener and a small distribution-API server.
   - **B. `docker load` from a tar.** Less code. The loaded image has no repository digest, so the Stage 0 check must be relaxed to the image config digest, which is weaker.
   - **C. Keep the public registry; use storage only as a backup.** No new code. The #345 criterion "deploys with no central registry" stays unmet.
2. **Maximum image size.** A provider setting, with a default of 16 GiB total per image. Decided by the coordinator under Florian's delegation; revisitable.
3. **The layer locator in the spec.** Not yet built. It is the only proto change this ADR implies. It takes DeployRequest field 17, because field 16 is taken by #520 (TSI public key). Decided by the coordinator under Florian's delegation.

## Consequences

- With option A, a deploy can succeed with no central registry, which is the #345 goal, for images the
  tenant has stored on its own nodes.
- The tenant must upload layers before it deploys. That is a real onboarding cost.
- The Agent gains one loopback HTTP listener. It is the first HTTP surface in the Agent, so it needs its
  own review under ADR-067 before L2.

## Amendment 1: the layer part of the delivery, and the reader (Proposed, 2026-12-23)

Decided by the coordinator under the owner's delegation for technical ADRs. Not accepted until the security read of the wiring PR.

1. **The grant and the layer map do not go through the Control Plane.** They travel as a separate sealed part of a lease's delivery, next to the spec, to the provider the tenant chose (ADR-045 §4). The part is read from the mailbox only. A push-deploy field for the same bytes is not part of this amendment: it is decided with the wiring PR, and until then the push path carries no layer part.
2. **A new envelope kind, `image-layers`, on the mailbox.** It is fetched from `GET {locator}/envelopes/{lease_id}/image-layers` with the same locators, bounds and candidate rules as the spec. The existing kinds are not changed, and an unknown kind is ignored. The part is HPKE-sealed to the Agent's own key under its own `info` (`openinfra-image-layers-part-v1`, the chain's genesis, the lease id), so it cannot be opened for another lease or read as a spec. It is bounded to 64 KiB, 512 layers, and 16 KiB of grant. Layers named twice are refused.
3. **What the part holds.** The encoded read grant for this lease and this Agent's key (ADR-068 Amendment 1), its `not_after`, and per layer digest: the blob id, the object id, the object's data key, and the plaintext size. Nothing here is committed by `spec_hash`. Every byte read is checked against its layer digest, so a wrong entry can only make a read fail. The part is signed by the lease's consumer (LY1), so only the tenant can write it. The outer frame is a scheme byte (0 Ed25519, 1 Sr25519, LY5), the signature (64 bytes), `not_after` (u64 LE, in clear), then the sealed part. The signed message is the domain `openinfra-image-layers-part-sig-v1\0`, the genesis, the lease id, `not_after` and the sha256 of the sealed part. The Agent reads the consumer from the finalized lease, checks the signature (strict Ed25519), opens the part, and refuses it when the part's own `not_after` differs from the frame's. A part that fails goes to the next candidate. Still open: `not_after` should come from the grant itself and not from a second field in the part (the grant is decoded in the wiring PR). The data keys do not expire with the lease: they stay in the Agent's layer store until the image is removed at lease end, and they are wiped from memory after use.
4. **Renewal (LY2).** The mailbox serves the `image-layers` path for this kind only. Its rules, decided by the coordinator on security's advice: the PUT signature names the kind, so a spec's signature is not valid here and the reverse; a stored part is replaced only by one signed by the same consumer whose grant has a strictly later `not_after`; the stored part is deleted when the lease ends, or at its `not_after` if that is earlier, not at confirmation; one part per lease, `not_after` at most 30 days from now (LY8), 256 leases and 16 per consumer in the layers store (LY6); a delete removes only the part it read (LY7). The Agent takes, among valid parts, the one with the latest `not_after`, so an expired part never hides a renewed one. The mailbox side is not in this PR and is open until its own PR lands. A part may not widen the blobs of the grant it replaces.
5. **The reader.** Each holder is one source, tried in order by the layer fetch. Each holder has one share of the image's time for the whole image (budget divided by holders). A holder whose share is spent, or that fails three reads, is not asked again. A holder that says "not here" in the first pass is asked again in a second pass, so one failure never leaves a layer short while that holder would serve it (RH9). A read ends once all the plaintext is out, so padding that a holder never sends cannot hold a layer (RH8). Each leaf is opened as it arrives (ADR-068 §4 sealed chunks, Go-written vectors). A chunk that does not open is a failed read, so the next holder is tried, as for a bad digest. The node's key comes from the finalized provider record; the node's address comes from the tenant's part, and must be a public literal IP (RH3). The registry holds no address (ADR-068 puts none on chain), so the address is tenant input.
6. **Where decryption happens.** In the reader, per leaf, before the fetch hashes the bytes. The key comes from the layer part, is wiped after use, is never logged, and is never in an error. The padding must be zero and the total must match the plaintext size before the padding is cut.
7. **Node keys and addresses.** The node's pinned key comes from the finalized provider record, never from the part. The node's address comes from the tenant's part and is checked to be a public literal IP before it is dialled; the registry holds no address. A part names at most 8 nodes, each address once, and each read makes at most 3 connects, with waits that double from 300 ms to 5 s (RH10). This amendment stays Proposed: points 1, 3, 4 and 5 were corrected on 2026-12-23 after the review of #865, and the open items (LY1 signature, LY2 mailbox path and renewal, RH4 fetch tests, the wiring) must close before it is accepted.
