# ADR-052: Content-addressed, signed container image registry (ECR equivalent)

## Status

Accepted (by the repository owner, 2026-12-18, via the project's decision card: the recommended
answers to the questions in the Decisions section were accepted, except the economy questions, which
stay open). This acceptance does not authorize implementation: every gate named in the Decision
section still applies. Written in response to issue #345 (Refs #345). Nothing here is implemented or
enforced by this document. Issue #345 names this ADR as its first deliverable; the implementation
is tracked separately and must not start before the accepting reviewer decides the open questions
at the end of this document.

**Numbering note.** `052` is the number assigned for this submission. `origin/main` at the time of
writing has no `051` file (the last numbered ADR before this one is `050`). Open proposal PRs were
not checked for a claim on `051`; if one exists, the accepting reviewer renumbers this file under
ADR-012's "strictly in submission order" rule.

## Context

### What issue #345 asks for

Issue #345 (title: "Registre d'images content-addressed et signé (équivalent ECR)") sets four
requirements: (a) a content-addressed registry keyed by OCI digest, with images signed by the
tenant and distributed between providers peer-to-peer with a local cache; (b) private images
encrypted for the chosen provider, as ADR-045 does for workload specs; (c) an Agent that refuses an
image whose digest or signature does not match the `spec_hash` committed on-chain; and (d) two
acceptance criteria: a deployment succeeds with no central registry reachable, and a modified image
is refused by the Agent. The issue's text itself says "ADR : registre d'images content-addressed".
This document is that ADR.

### Today's state, read from the code

Every claim below was checked against the file and line given. Line numbers refer to `origin/main`
at commit `17412b0`.

**Runtime.** Docker is the workload runtime, through bollard. ADR-006 fixes it and says Kubernetes
is deferred. `provider-agent/crates/agent-executor/src/lib.rs` is the Docker executor.

**The Agent pulls images by reference, from whatever registry the reference names.**
- `lib.rs:378` defines `async fn pull_image(&self, image: &str)`; it calls bollard's `create_image`
  with `from_image: image` (`lib.rs:380-381`), under a 180-second timeout (`lib.rs:379`).
- `lib.rs:554` calls `create_container` with `Config.image = spec.image` (`lib.rs:543`).
- `lib.rs:575-577`: when `create_container` returns HTTP 404, the executor calls `pull_image` on the
  same reference and retries the create once. No digest or signature is checked on that path.
- I found no registry-host allowlist and no signature check in `agent-executor`. A grep for
  `cosign`, `notary`, and image-signature terms over `provider-agent/` and `control-plane/` found no
  implementation (only an unrelated envelope-signature package, `control-plane/internal/envelopesig`,
  which signs ADR-045 mailbox envelopes, not images).

**Admission checks on the Agent side are weaker than the lease commitment implies.**
- `lib.rs:1034-1037` validates `request.image` only as non-empty, at most 255 bytes, free of
  whitespace, and free of `://`. It does not require the `name@sha256:<64 hex>` form.
- The lease's `resource_hash` does bind the image string. The Control Plane computes it as
  `sha256("openinfra-resource-v1\0" || definition || 0x00 || image)`
  (`control-plane/internal/orchestrator/worker.go:807-815`, assigned at `worker.go:281`). The Agent
  recomputes the same value (`provider-agent/crates/agent-api/src/lib.rs:986`, recomputed at
  `lib.rs:1243`) and refuses with `ResourceHashMismatch` (`lib.rs:1245`). A test for a tampered image
  name exists at `lib.rs:2826`. This check proves the Agent runs the image the lease committed to. It
  does not prove the image's bytes match a digest, because the committed string is only a reference.
- The protocol says so in its own comment: `protocol/proto/openinfra/agent/v1/agent.proto:162-170`
  describes `workload_definition` as the bytes the Control Plane hashed, "binding image + full
  definition", and the Agent refuses on mismatch. `agent.proto:85` declares `string image = 3`.

**Digest pinning is enforced at one entry point only.**
- `control-plane/internal/workloadapi/service.go:31` defines `digestImage`, a regex that requires
  `@sha256:` with 64 lowercase hex characters.
- `service.go:405-406` rejects a container workload whose image does not match it. VM workloads take
  a different path (`service.go:387-391`: `https://` URL plus a 64-hex `vm_image_sha256`).
- The tenant-signed path (ADR-045 v2, `control-plane/cmd/tenantctl`) does not appear to go through
  that check. `tenantctl/main.go:21` shows a usage example with the tag reference
  `docker.io/library/busybox:1.36`, and `tenantctl/main.go:89` describes `--image` only as "the
  workload image (OCI reference)". This is a gap as far as the code I read shows. I did not trace
  every call path to confirm it.

**Local image cache.** Docker's own image store is the only local cache. No cache keyed by digest
exists in the Agent. Image pulls are not bounded by size, and the only bound is the 180-second
timeout at `lib.rs:379`.

**Quota and isolation rules already in code.** `lib.rs:518-522` sets, on every container,
`memory`, `memory_swap` equal to memory, `nano_cpus`, `pids_limit`, and
`security_opt: ["no-new-privileges:true"]`, and `cap_drop: ["ALL"]` (`lib.rs:523`). The workload
count is bounded by `max_workloads` (`lib.rs:843`, reserved at `lib.rs:1435`). `AGENTS.md` requires
all of these for Docker workloads.

**Digest pins already exist in the repository.** `deployments/docker-compose.yml:110` pins the
`ipfs/kubo` image by digest, as ADR-037 §8 requires for the frontend-distribution service.

**VM images are pinned separately.** `protocol/proto/openinfra/agent/v1/agent.proto:242-243` carries
`vm_image_url` and `vm_image_sha256`. `provider-agent/crates/agent-executor/src/vm/mod.rs:115` stores
the digest, and `vm/image.rs:72` validates it as 64 hex characters. VM image policy is still open
(#176) and is out of scope here.

### What the kill test requires

ADR-043 §2 defines the Control-Plane-kill test: rows K1–K9 must pass on a network with no Control
Plane or Portal process running. Row K4 is "the chosen Agent deploys it and reports `RUNNING` only
after finalized lease confirmation". Issue #345's first criterion (a deployment succeeds with no
central registry reachable) is a K4 property. This ADR must add no authority to the Control Plane
and must not make any registry a required party the Control Plane alone controls.

### Constraints this ADR must respect

- **ADR-012 §3, data classification.** Container images are classed as "Content hash, High
  availability, Public or tenant-private, Long retention, External registry today". The target is
  "content-addressed; the digest is pinned in the lease so the chain fixes which image ran without
  storing it". Private images and secrets are tenant-private. The one-way rule applies: no image
  payload, no tenant data, and no secret goes on-chain. Only hashes and commitments do.
- **ADR-012 §6.** Introducing another database or a new decentralized storage layer requires its
  own accepted ADR. ADR-037 partly fulfilled the ADR-021 gate for static frontend assets only; the
  broader object-storage scope (#58, #59) is still open.
- **ADR-012 §7.** Each stage must keep its predecessor operable for one release.
- **ADR-044 §3, check 2.** The Agent refuses any deploy whose recomputed `resource_hash` differs from
  the finalized lease's.
- **ADR-045 §2–§3.** Workload specs are committed by `spec_hash`, and private material is encrypted
  with HPKE to the chosen provider's X25519 key.
- **ADR-048 and ADR-050.** No NIST curves (P-256, P-384, P-521) for any signature. Long-lived
  identities use the composite Ed25519 + ML-DSA signature.
- **ADR-049 §4.** Key rotation is an on-chain link from the old key to the new one.

## Decision

### 1. An image is identified by its OCI manifest digest

A workload's image identity is the OCI manifest digest, `sha256:<64 hex>`. A reference without a
digest is not a valid deploy input on any path. Tag references (`name:tag`) are accepted only by
tooling that resolves them to a digest before the spec is signed, never by the Agent.

- The digest is part of the `workload_definition` the lease commits to through `resource_hash`
  (today's `worker.go:807` and `lib.rs:986`), so the chain fixes which image ran without storing it.
  ADR-012 §3's target placement is therefore unchanged.
- Validation of the digest form moves into the Agent, not only into the Control Plane's
  `service.go:405`. The Agent must refuse a container deploy whose image lacks an `@sha256:` pin.
  This removes the gap noted in Context for the tenant-signed path.

### 2. The registry is a source of bytes, not an authority

No registry, mirror, or peer is a trust root. The Agent accepts bytes only when they hash to the
digest the lease committed to. A registry can therefore serve, lose, or refuse content, but it cannot
change what the Agent runs.

- **Baseline source: any OCI-compatible registry by digest.** The Agent pulls `name@sha256:...` from
  a source it is configured to use. The Agent must not treat a source's response as authoritative
  for the digest.
- **Additional sources: mirrors and peers.** The Agent may pull the same digest from a local mirror
  or from another provider's Agent. Each source is untrusted by definition, and each pull is
  verified against the digest before the image is used.
- **Nothing central is required.** A deploy succeeds if at least one source the Agent is configured
  for holds the digest. If none does, the deploy fails explicitly with a distinct error. It never
  falls back to an unverified image.
- **Peer-to-peer transport is not decided here.** The issue asks for P2P distribution. Choosing the
  transport, the peer discovery method, and any storage layer is a separate decision (see Out of
  scope). This ADR fixes only the interface: a source yields bytes, and the Agent verifies them.

### 3. Verification before use

For each deploy, in this order, before any container is created:

1. **Form check.** The reference is `name@sha256:<64 lowercase hex>`. Otherwise refuse
   (`InvalidRequest`, as `lib.rs:1034` already does for other malformed images).
2. **Lease check (unchanged).** `resource_hash` is recomputed and compared with the finalized
   lease's (ADR-044 §3 check 2; `lib.rs:1243-1245`).
3. **Signature check.** The image's signature set verifies against the signer policy in the spec
   (§4). Verification uses the digest, not the tag or the source. Refuse on any failure.
4. **Content check.** The manifest bytes hash to the pinned digest. Each layer blob hashes to the
   digest its manifest names. Refuse on any mismatch. A partial download is discarded, never kept.
5. **Local-store check.** Immediately before `create_container`, the Agent confirms that the local
   image it is about to use is the same content as the digest, by comparing the local image's
   repository digest to the pinned digest. A local image that carries the right tag but another
   digest is refused. Docker's own cache is not trusted by name.

The executor's `lib.rs:575-577` fallback is replaced by this sequence. The retry after a 404 may
pull only by the pinned digest, and the pull is verified as above.

### 4. Signatures

**What is signed.** The publisher signs the manifest digest, under a domain-separated message:

```
signed_message = "openinfra-image-signature-v1\0" || image_digest || signer_id || signature_scheme_id
```

The signature covers the digest only. It does not cover a lease or a provider, because the lease
already authorizes the deployment. A signature proves who published the image. It does not prove
the image is safe to run (see the threat model).

**Who signs.** The tenant is the primary signer. ADR-045 makes the tenant the consumer and the owner
of its workload spec, and the issue asks for signatures "par le tenant". The tenant's own signature
is the default. A tenant may additionally require signatures from named third-party publishers. The
signer policy is part of the signed spec, so it is committed by `spec_hash` (ADR-045 §2) and cannot
be changed by a provider or by the Control Plane.

**Algorithms.**
- Ephemeral or per-workload signing keys: Ed25519 (ADR-048 allows it).
- Long-lived publisher identities: the composite Ed25519 + ML-DSA-65 signature from ADR-050 §1. A
  signature is valid only if both components verify, and the composite domain prefix from ADR-050 §1
  is used in addition to the prefix above. ML-DSA-87 is reserved for validator, governance, and CA
  keys, so it is not used for publishers by default.
- No NIST P-256, P-384, or P-521 at any point in the chain.

**Where it lives.** The signature set travels inside the encrypted spec envelope (ADR-045 §3). It is
therefore committed by `spec_hash` and confidential to the chosen provider. On-chain, only the
`spec_hash` commitment is visible, as ADR-045 §2 already provides. Signatures are not published to a
registry in this ADR.

**Rotation and revocation.** Long-lived publisher keys rotate by the on-chain old-to-new link of
ADR-049 §4. A revoked key's signatures are refused for any deploy whose lease was finalized after the
revocation block. Revocation list distribution is an open question.

### 5. Private images

Private image content is not published to a public source by this design. Pull credentials for a
private registry are tenant-private material:

- The credentials are encrypted with HPKE to the chosen provider's X25519 key (ADR-045 §3), with the
  same `info` binding to the lease. They are never on-chain, never in a shared mirror in plaintext,
  and never in logs.
- Encryption of the layers themselves (for example, per-recipient OCI layer encryption) is not
  decided here. It is an open question. Until it is decided, a private image is pulled over an
  authenticated connection only, and its layers are cached locally under the Agent's own state, not
  in any shared peer cache.

### 6. Storage, publication, and who pays

The decisions about who pays for storage and who may publish are product choices. They are recorded
as open questions and are not decided by this ADR. Until they are decided, the implementation may
only use images the tenant publishes to a source the tenant controls, and must not operate any
public publish path.

### 7. Rollout and rollback (ADR-012 §7)

| Stage | Scope | Gate |
|---|---|---|
| 0 | Digest form check in the Agent (§1, §3 step 1), local-store check (§3 step 5), removal of the unpinned 404 retry (§3). No signatures yet. | Accepting this ADR. Tests in "Tests required" 1–4 and 9. |
| 1 | Signature verification in **report-only** mode: the Agent logs and reports a verification result but does not refuse. Off by default. | Stage 0 passing on a three-provider test network. |
| 2 | Signature verification **enforced** for workloads whose spec requires signatures. Unsigned workloads keep working as today. | Stage 1 data, and the signer policy decided (open question 3). |
| 3 | Mirror and peer sources, behind a configuration flag. Direct pull by digest remains the default. | A separate ADR for the transport (see Out of scope). |

**Rollback.** Each stage keeps the previous stage operable for one release. Rolling back a stage
disables the flag that enabled it. It never switches to unverified pulls. The minimum fallback is
direct pull by digest with the form check and content check, which is what Stage 0 already requires.
A rollback that would deploy an image without a digest check is not an allowed rollback.

**Relation to the kill test.** Stages 0–2 add no Control Plane role. The Control Plane keeps only
what it does today, passing the reference to the Agent (`worker.go:356`). Under ADR-043 §3, the
Agent's own pull is what K4 requires, and it becomes the only path in Stage 3.

### 8. Explicitly not added

- No new Control Plane authority. The Control Plane does not sign, verify, store, or approve images.
  It may index them later, as a Portal does, but it is never a required party.
- No registry service hosted by this project. If one is ever run, it is an optional source, not an
  authority.
- No Kubernetes. ADR-006 fixes Docker as the runtime.
- No new database and no new storage layer in this ADR (see Out of scope).

## Threat model

Assets: the integrity of the image the Agent runs, the confidentiality of private image credentials
and private layers, the Agent's host and its other workloads, and the tenant's ability to choose
which publishers it trusts.

| Adversary | Attack | Mitigation in this design | Residual risk |
|---|---|---|---|
| Registry operator | Serves altered layers or manifests under a valid tag | §3 steps 4–5: content check by digest | None for integrity. The registry still sees which digests are pulled and when (metadata leak). |
| Mirror or peer | Serves a different image for a known digest | §2 and §3 step 4 | Availability: the peer can withhold, so the Agent must try another source or fail explicitly. |
| Tag mover | Re-points a tag to a new image after signing | §1: the lease commits to the digest, not the tag | None for pinned deploys. Tag references are refused by the Agent. |
| Malicious publisher | Signs a malicious image with a valid key | Signature proves provenance, not safety. The Agent's container limits (`lib.rs:518-523`) and `max_workloads` still bound the damage. | High, by design. Trust in a publisher is the tenant's choice; this is open question 3. |
| Key thief | Steals a publisher's private key and signs a new image | §4: rotation link (ADR-049 §4), revocation list (open question 4). Composite signatures force an attacker to break both Ed25519 and ML-DSA-65 for a long-lived key, which protects against a future quantum adversary only, not against theft. | Until revocation is in place, a stolen key is valid for any unrevoked lease. |
| Signature stripper | Removes one component of a composite signature and replays the other | ADR-050 §1: both components must verify, under a composite domain prefix | None if the prefix and the rule are implemented as written. |
| Signature replay | Reuses a valid signature for a different image | The signed message contains the digest, the signer ID, and the scheme ID | None; a valid signature is for exactly one digest. |
| Downgrade | Strips the signer policy from a spec, or removes the signature | The policy is part of the signed spec and committed by `spec_hash` (§4). A spec that requires a signature and has none is refused. | If the tenant's own spec omits the policy, the Agent cannot know it was meant to be required. That is the tenant's choice. |
| Malicious provider | Runs a different image than the lease committed to | `resource_hash` check (ADR-044 §3), and local-store check (§3 step 5) | A provider can run the correct image and read its plaintext. This is inherent to any non-confidential-compute design (ADR-022 is not accepted). |
| Malicious or compromised Control Plane | Sends a different image reference in `DeployRequest` | `resource_hash` mismatch refuses the deploy (`lib.rs:1245`) | Availability: the Control Plane can refuse to deploy at all. That is outside this ADR. |
| Local cache poisoning | A local image is tagged to look like the expected one | §3 step 5: the digest is compared, not the name | None if the comparison is implemented. |
| Cross-tenant cache leak | A private layer in a shared cache is read by a tenant who learns its digest | §5: private layers are not in shared caches | The digest of a private image is itself sensitive if the tenant chooses to publish it. |
| Resource exhaustion | A very large image or a slow source | Pull timeout (`lib.rs:379`), plus a maximum image size (open question 6) | Disk use on the provider until the size limit is decided. |
| Credential theft | A pull credential is read from the spec or from logs | §5: HPKE to the provider, and no logging of credentials | The chosen provider can read the credential it needs to pull. This is inherent. |

**Explicitly not solved here.** Operator-level collusion (ADR-012 §2). A malicious but validly signed
image (above). Kernel or Docker daemon compromise, which ends the isolation the executor sets up.
Confidential computing (ADR-022).

## Tests required

A future implementation must pass all of these before it is enabled on any network. Each test is
written as a behaviour, not as a mock.

1. **Form.** A deploy with a tag-only reference, a missing digest, an uppercase or short digest, or a
   `://` URL is refused with `InvalidRequest`, and no container is created.
2. **Digest mismatch (issue #345 acceptance criterion 2).** A manifest or layer whose bytes do not
   hash to the pinned digest is refused, the partial download is removed, and no container is
   created. The test uses a fake source that returns altered bytes for a real digest.
3. **Tampered image.** A `DeployRequest` whose image differs from the committed reference is refused
   with `resource_hash_mismatch`. This extends the existing test at `lib.rs:2826` to the digest form.
4. **Local-store check.** A local image with the expected tag and a different digest is refused. The
   test seeds the local store with such an image before the deploy.
5. **No central registry (issue #345 acceptance criterion 1).** With the Control Plane stopped, the
   network-level registry hosts blocked, and at least one configured mirror or peer holding the
   digest, the deploy succeeds and reports `RUNNING` only after finalized lease confirmation (K4).
   The same test with no source holding the digest fails explicitly and does not report success.
6. **Signature, valid.** A composite Ed25519 + ML-DSA-65 signature over the domain-separated message
   verifies, with golden vectors shared between Rust and Go in the same idiom as
   `testdata/spec-hash-v2.json`.
7. **Signature, invalid cases.** Each of these is refused: a missing signature when one is required,
   a wrong signer, a signature over a different digest, a signature with one composite component
   removed, a signature whose composite domain prefix is changed, a signature by a revoked key, and a
   signature by a key that did not exist at the lease's finalization block.
8. **Downgrade.** A spec whose signer policy requires a signature cannot be deployed with the policy
   stripped, because the policy is committed by `spec_hash` (the Agent recomputes it, ADR-045 §2).
9. **Form of the default path.** Container limits and isolation are unchanged: `pids_limit`,
   memory and swap, `nano_cpus`, `no-new-privileges:true`, and `cap_drop: ALL` are asserted on the
   host config created for an image deployed by digest (extends the test at `lib.rs:3537-3543`).
10. **Private image.** Registry credentials are encrypted to the provider and bound to the lease by
    the HPKE `info` (ADR-045 §3). A credential decrypts only on the chosen provider and cannot be
    replayed into another lease. The test asserts that no plaintext credential appears in logs or
    in the local cache directory.
11. **No payload on-chain.** An extrinsic that commits a workload carries only the digest, the
    `spec_hash`, and the signer public keys. A test asserts that no image layer, manifest body, or
    credential appears in the extrinsic or the chain state.
12. **Rollback.** Disabling each stage's flag returns the Agent to the previous stage's behaviour,
    and no stage rollback can enable an unverified pull (test: a stage rollback with a tampered
    image is still refused).
13. **Quota.** An image deploy that exceeds `max_workloads` is refused, as today (`lib.rs:843`).
14. **Cross-language conformance.** Rust and Go compute the same `signed_message` and the same
    `resource_hash` for the golden vectors, and each rejects the other's invalid vectors.

## Out of scope

- **Any new database or storage layer.** This ADR introduces none. Any database or storage layer
  needed for a peer-to-peer image store, an image index, a pinning service, or a signature
  transparency log requires its own ADR under ADR-012 §6 before it is introduced. ADR-037 partly
  fulfilled the ADR-021 gate for static frontend assets only, and #58/#59 still need their own
  decision.
- **The peer-to-peer transport and peer discovery.** Choosing a transport (for example, a content
  network or libp2p), the discovery method, and the pinning strategy is a separate decision with its
  own ADR. ADR-012 §4 requires any such stage to state its pinning and retention strategy.
- **A hosted registry service.** If the project ever runs one, that is its own decision and an
  optional source under §2.
- **VM image policy (#176).** VM images keep their existing `https://` plus `vm_image_sha256` path.
  This ADR does not change it.
- **Encrypted OCI layers and their key management.** Deferred (open question 5).
- **Storage pricing, billing, and retention contracts.** Deferred (open question 1).
- **Publisher governance and the trust roots for third-party publishers.** Deferred (open question 3).
- **Signature transparency logs.** Not part of this ADR.
- **Kubernetes and any runtime other than Docker.** Prohibited by ADR-006.
- **Confidential computing for images.** ADR-022 is not accepted.

## Consequences

- The Agent gains a checked path from digest to container. Stage 0 alone removes the gap where a tag
  or an unverified 404 retry could run an image no lease committed to.
- The lease's `resource_hash` already binds the image string, so the on-chain shape does not change.
  No new chain storage item is required for Stage 0 to 2.
- Tenants who publish images must produce digests and, once Stage 2 is enabled, signatures. This is
  a real onboarding cost, and it is the price of the content guarantee.
- The tenant-signed path (ADR-045 v2, `tenantctl`) needs its image validation brought in line with
  the Control Plane's `service.go:405`. This is a change in `control-plane/cmd/tenantctl` and its
  example, not in this ADR.
- Providers store images in the local Docker store as today, plus a verification step. Disk use is
  bounded only by the open size limit (open question 6).
- Future image-related decisions have a documented shape: digest, verify, source-independent.

## Decisions (accepted 2026-12-18)

- Q2 (who may publish): tenant-only at start. No public image directory until a governance allowlist exists under ADR-049. Reason: an open directory needs a trust root first.
- Q3 (trust roots): none at start, the tenant signs only. Named publishers or a governance-maintained list come later, under ADR-049. Reason: no trust root has been decided.
- Q7 (publisher signature algorithm): ML-DSA-65 per ADR-050 §1, not ML-DSA-87. Reason: ML-DSA-87 is reserved for validator, governance and CA keys.
- Q8 (tag references): refused on the Agent path. `tenantctl` does not resolve a tag before signing. Reason: a tag can move, so only digests are signed.

## Open questions for the accepting reviewer

1. **Who pays for storage?** The tenant, through escrow (ADR-029), the provider as a cost of
   participating, or the publisher pinning its own images. This decides the pinning and retention
   cost model and must be settled before any public publication.
4. **Revocation.** How are revoked publisher keys distributed to Agents, and what is the lag the
   design accepts?
5. **Private image layers.** Are layers encrypted at rest and in transit beyond the authenticated
   pull, and if so, with per-recipient OCI layer encryption or with a provider-keyed scheme?
6. **Maximum image size and cache bound.** What size limit applies per image, and what total cache
   size may an Agent use before it evicts unreferenced digests?
9. **Stage 3 transport.** Which peer-to-peer transport is acceptable, and does it require a new
   storage ADR? Answering this is a precondition for the P2P part of issue #345 to move forward.

## Verification

- Docs only. No code, build, or test was run for this change. Cargo and Go commands were not run
  because the change touches no component.
- Every claim about today's state was checked against the file and line cited in Context, by reading
  the file in the `origin/main` worktree at `17412b0`.
- Two claims are inferences from the code I read, not verified by a run: that the tenant-signed
  submission path does not validate the digest form (Context, "Digest pins"), and that no
  registry-host allowlist exists in `agent-executor`. Both should be checked by the implementing PR.

## Amendment 1: image pulls run outside the Agent's operation lock (Accepted 2026-12-24, decided by the coordinator under Florian's delegation for technical ADRs)

Status: Accepted. Written with the change in `provider-agent/crates/agent-executor/src/lib.rs`
(`deploy_pulling_outside_lock`, `begin_deploy`), and in effect with that change.

Before this amendment the whole deploy ran under `operation_lock`, the image pull included. A pull
that hung (a registry that accepts the connection and never answers) held the lock for up to the
pull timeout, so a Stop of another workload on the same Agent waited behind it and could miss its
deadline.

CP2b (the Agent's pull limits, as they stand now): a deploy whose image must be pulled is answered at once
with the pulling message while its pull runs in the background, and the Control Plane reads that answer as its own
busy kind. A failed background pull is kept for the next ask as a counted failure. A background pull that no ask
comes for in 90 s is cancelled, and its record is withdrawn when this deployment created it; a pull awaited inline
(the chain path) is never cancelled for lack of asks. A tenant refused a place waits in a bounded line, and keeps its
turn while it asks again within 90 s of its last ask. When others wait, a pull that moves too few bytes while it
downloads gives its place up. One of the places is kept for a tenant proven on this Agent: one whose workload has
been Running for ten minutes on a lease confirmed on chain, read from the stored records, so a workload started and
stopped at once proves nothing. A proven tenant holds one pull of that place at a time. A tenant that is not proven,
or has no tenant (the gRPC path), may take the other places.
No pull has a total time limit while it moves bytes and nobody waits for its place. A pull that someone waits for
is ended busy, not counted, after 10 minutes (the Control Plane gives up its own wait at 30). Only one such cut, or
one slow cut, is taken per 30 seconds across all pulls, the oldest first, so one waiter ends one pull. No pull may run
longer than 90 minutes: the chain drops an unstarted lease 4096 blocks after scheduling, which is at least 102
minutes at the fastest legal block cadence. Each pull is bounded in size: it is refused once its layers announce, or it has moved, more than 10 GiB,
compressed; that refusal is final, since the same image is never smaller. A provider may set the bound with
OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES (a positive number of bytes; any other value keeps 10 GiB). The Docker disk keeps a floor of the larger
of 10 GiB and 10 percent of the disk: a pull does not start unless the disk keeps that floor plus 10 GiB, and a pull
that brings the disk under the floor is ended busy, the newest first. An Agent that cannot see the disk keeps the
180 s limit on each pull. The give-up texts are one shared vector (protocol/testvectors/pull_given_up.json).

The order of operations for a deploy is now:

1. Under the lock: the request checks, the tenant grant, the volume checks, and the reservation of
   the workload's record. The reservation holds the workload's place while its image comes in. A
   workload that cannot pull now, or whose pull is already in flight, is refused as busy before
   anything is reserved or written (see 3).
2. Outside the lock: the image pull (`prepare_image`), with no total deadline while it moves bytes (see the
   limits above). A Stop of the workload cancels this pull.
3. Limits: at most 4 pulls in flight on an Agent, and at most 2 of them for one tenant (the tenant
   key is the tenant account, or none for a workload without a tenant). A workload refused by a
   limit is refused as busy (`BusyRefusal`, sent to the Control Plane as `ResourceExhausted`). Nothing
   is written for it: its record is not touched, and a later deployment starts over.
4. Under the lock again: `deploy_locked` runs its usual checks before anything is created. A workload
   stopped during the pull is refused as already stopped, and a workload whose record changed is
   refused rather than created. The digest check is the same one `create` always made.

The Agent's event loop takes the place of a deployment (step 1, `Executor::begin_deploy`) and then
hands steps 2 to 4 to a task of their own, so it takes its next event before the pull ends. A failed
deploy releases its tenant's network under the lock, as before.

Rules this sets:

- A pull holds its reservation, so a second workload cannot take the Agent's last place while the
  first one's image comes in.
- A Stop does not wait for a pull. It cancels its own workload's pull and then takes the lock. This
  holds for container workloads only: a VM's stop is not covered by this amendment (PQ8). It holds
  for the Stop RPC and for stops the event loop takes after a deployment's place is taken (step 1).
  A stop of a workload whose place is not yet taken finds nothing to cancel, and its deploy has not
  reserved, so nothing is pulled for it either.
- Two deployments of one workload never run at once: the second is refused as busy while the first
  is in flight, and the first one's record is not touched.
- A failed pull closes the record as `Failed` unless a Stop closed it first.

Clarifications the limits do not cover:

- A pull that makes no progress is given up. Progress is a rise of the downloaded bytes of the layers
  while any layer downloads: 30 s without one is the limit (PQ3b, PQ11). After the last layer has
  left the download phase, Docker's verify and extract get 120 s of silence. The total limits are those
  above: 10 minutes with a waiter, 90 minutes without one. The 30 s rule was read in Docker's source for the containerd image store and
  in the classic store's event rule; it is not yet measured on every image store (open point below).
  The same 30 s limit covers the wait for the first event: a registry that sends no
  status within 30 s of the request is given up at 30 s, before Docker's own timeout (about 70 s on a
  registry that never answers). A healthy registry that takes more than 30 s to answer is given up the
  same way. That attempt ends as an Agent refusal (AGENT_DEPLOY_FAILED), and the Control Plane retries
  the deploy after 5 s. The workload ends FAILED for the tenant only when the Control Plane's attempt cap
  is reached (default 10, issue #138), not on the first slow answer.
- When all 4 slots are taken, a newcomer may take the place of the oldest pull older than 60 s of the
  tenant holding the most pulls, if that tenant holds at least two and more than the newcomer does
  (PQ3c, PQ10). A tenant's only pull is never evicted. The place is given only once the newcomer holds
  its own reservation (PQ9). The evicted deployment is refused as busy, not failed; if it created its
  record, that record is taken back so it holds no slot, and the Control Plane retries it later.
- A deployment whose image is already present under its pinned digest starts no pull and takes no
  slot (PQ3a). The presence check runs outside the lock, and gives up after 2 s: no answer counts as
  not held (PQ12). A deleted image is caught by the create step, which still pulls under the lock
  (PQ5b, to be closed).
- The tenant key is the tenant account for a deployment that carries one. A deployment without a
  tenant, which includes every deployment that reaches the Agent over gRPC in this version, uses the
  same key: all gRPC deployments share one share of 2 pulls, and the Control Plane is their only
  caller on that path.
- The pull watcher (ADR-044) hands each verified spec to a deploy task, bounded at 4 tasks at once.
  A lease is in a task from the hand-off until the task ends, so it is never handed off twice. A
  task that ends in a refusal leaves its lease to be tried on a later cycle (PQ4).

Open points, before a real network:

- Progress on every Docker image store. The 30 s rule was read in Docker's source for the containerd
  image store and the classic store's event rule, but not run against a real registry on each store.
  Until it is measured, the 30 s is a reading, not a guarantee.
- One deployment per owner and Agent over gRPC. Today all gRPC deployments share one share of 2. With
  several owners deployed that way, one slow registry can hold the share and make every other owner
  wait. Either the Control Plane keeps at most one deployment per owner in its pull phase on each
  Agent, or gRPC deployment is refused to more than one owner on a real network (pull mode only).
  The choice is not made in this amendment.

Tests (in `agent-executor`, `agent-api`, and the Control Plane's orchestrator): a Stop finishes while
another tenant's pull hangs; a Stop cancels its own pull and the later deployment is refused, with
nothing created; a second workload cannot overbook the Agent while a pull holds its place, and the
refused one never pulls and leaves no record; a second deployment of a workload with a pull in flight
is busy and leaves the first one's record alone; a deploy's place is taken before its pull, so a stop
behind it is not held; the Deploy RPC answers a busy refusal with `ResourceExhausted`; the Control
Plane waits for a busy refusal without counting an attempt, and a busy-refused workload deploys once a
slot is free.

Not done here: a queue of pulls waiting for a slot. A pull refused by a limit is waited for by the
Control Plane through the busy wait this amendment adds (`AGENT_BUSY`, bounded by the same limit as
the registrar's busy wait).

Measured on the CI runner (run 51586973088, Docker on ubuntu-24.04, a 1 GiB data root): a pull cut after
some layers finished does not keep them. The next try downloads and extracts those layers again, and the disk is
given back in full at each cut. The measurement test measure_a_cut_pull_does_not_keep_its_finished_layers asserts
this fact, and turns red if Docker starts to keep finished layers.

The rule for a pull that someone waits for:

- At 10 minutes, the pull is cut busy, as before, unless it may take the ten more minutes. It may when no other
  pull holds them (one per Agent), when no other running pull was first cut earlier, and when its account did not
  have the last ten more minutes while another account is pulling. A gRPC pull with no tenant counts as its own
  account. The first cut of a deployment is kept until it has had the ten more minutes, finishes or stops, at most
  90 minutes after its last ask.
- A pull that still runs at 20 minutes while someone waits ends at once, counted as given up, with the text "did not
  finish within 20 minutes while others waited; this provider is too busy or too slow for this image now; try
  another provider; the place is given up". It does not wait for the cut gap.
- A pull that nobody waits for is not ended. A waiter that comes after 20 minutes gets a busy answer, not a count, unless its pull is the one that had the ten more minutes: that pull's end at 20 minutes is counted.

The rule for a waiter: a waiter counts for a pull when a cut of that pull could let it in, that is, when its own account's share of pulls is not full, or when the waiter and the pull are both gRPC pulls (no tenant). A pull with less than half the disk floor free ends at its next tick, with no cut gap. An Agent that cannot read the free space of Docker's root folder logs one warning and checks no disk for pulls; in Compose the provider container does not mount that folder, so this is the case there. An Agent that refuses a pull for lack of free space logs one line when the refusal starts, and logs again only after a pull has been admitted.

The accepted limit: from five accounts that each keep a long image running, no rule of this kind keeps the wait of an honest image short. The answer there is the cost of a lease and of kept layers (ADR-077), and it is accepted as the limit.

## Amendment 2: signer policy, unsigned images, and the proof on the test stack (Accepted 2026-12-25)

Status: Accepted 2026-12-25 by the repository owner (Florian, via the decision card). Text only. No code depends on it. Florian accepts or rejects it; nothing in this amendment
turns enforcement on for any provider.

**What changes in the accepted decisions.** Q3 (trust roots) stays as accepted: the tenant signs, and no third-party
publisher is named. This amendment does not change Q3. Named third-party publishers are left to a later decision
under ADR-049, and are not part of this amendment.

**The key that signs.** By default the signing key is the separate image key that `tenantctl image-key new`
creates. It is not the wallet key. A signature by a key that lives in the wallet would let a leaked wallet forge
image signatures, which is why the image key is separate. A spec with no signer policy requires nothing and
refuses nothing, so every image signed by today's tool keeps working.

**The signer policy (the field).** A spec may carry a signer policy, a new field of the workload spec inside the
envelope of ADR-045 §3. It is field 14 of `DeployRequest`, one message with two parts: the mode (`any` or `all`)
and the list of accepted signers, one to four, each named by its 32-byte key id (the BLAKE2b-256 of the composite
public key, ADR-050 §1). Field 15 stays reserved. A policy that is present always requires a signature: there is no
policy that only reports. An empty list, a repeated signer, more than four signers or an unknown mode is refused.
The policy is committed by `spec_hash`. The field is MUST-UNDERSTAND: the same change adds 14 to the
must-understand list in Rust and in Go (17 to 20 today), so a spec that carries it commits under spec v3, and an
Agent that does not know the field refuses the spec. An older Agent therefore never runs a spec that asks for a
check it cannot make, and never runs it unchecked while the customer believes it is checked.

**What a provider that does not check yet does.** Stage 1 (report-only) checks the signature set and logs the
result. It never refuses or delays a deployment. Report-only does not satisfy a policy that requires a signature:
a spec with a policy is refused before any pull by every provider that does not enforce, whether its report-only
switch is on or off, with the reason "this provider does not check image signatures". The Agent decides on the
policy before it looks at the payment, so a customer who has not funded the escrow yet never does so for a refused
spec. Without a policy, the spec runs as today.

**Before the payment.** The tenant's tool (`tenantctl submit`) refuses by itself a submit whose policy requires a
signature and has none, or whose signatures do not satisfy the policy by the rules below. It also asks the chosen
provider whether it enforces. If the provider answers no, or does not answer, the tool refuses and pays nothing.

**The money, exactly.** A lease that a provider refuses stays pending. `tenantctl stop` ends it at any time and
returns the escrow in the same call. From 200 blocks after the lease was scheduled (about 10 minutes) it returns the
whole deposit too; earlier, the base deposit is burned. An abandon returns the deposit but does not close a funded
escrow: the customer then asks for it with `tenantctl escrow refund`. The transaction fees are never returned. The
tool prints this with the refusal.

**Several signatures and several keys.**
- The policy states whether one valid signature is enough (`any`) or every named key must sign (`all`).
- Without a policy, report-only checks the first four signatures and its log line gives the number carried. With a
  policy, a spec that carries more than four signatures is refused.
- A key or a signature that does not have the exact size of the composite scheme (Ed25519 plus ML-DSA-65) counts
  as one that does not verify.
- A signature by a key that the policy does not name is ignored in both modes. `any` passes when one named signer
  has a signature that verifies. `all` passes when every named signer has one. A bad signature never hides a good
  one.

**Which images the check covers.**
- Covered: ordinary image pulls, layer images (the same manifest digest, through the local mirror), and function
  images.
- Not covered by this amendment: managed database images (field 19), VM images and the gRPC push path. A request with
  a policy is refused there, with the reason "image signatures are not checked for this kind of workload".
- On every start, and on every redeploy or restart, the digest in the spec is the one verified. A spec's digest
  cannot change after it is signed without changing `spec_hash`.

**Refusal reasons the Agent can tell apart.** With a policy, an enforcing Agent refuses with the first that applies:
1. "the spec requires an image signature and carries none";
2. "no signature is by a signer the spec names" (every signature carried is by another key);
3. "the signature of a named signer is missing or does not verify for this digest" (this covers an image changed
   after signing: the Agent sees a digest and a signature that do not match, not why).

Without a policy, a report-only log line says "valid for the key it carries", "does not verify", "unsupported key" or
"unsigned". It is never a check of who signed.

**Limits of the protection.**
- The digest already pins the image. The customer writes that digest into the spec, so a signature adds nothing
  against a provider or a registry that serves the wrong bytes under a correct digest, which the digest already
  catches.
- The policy travels in the spec, and the spec is written with the wallet. Whoever holds the wallet can write a spec
  with no policy, or with their own key in it. The check therefore does not protect against a stolen wallet. A policy
  tied to the account on the chain would, and that is a later decision.
- What it does protect: a customer who gets the digest from somewhere else, for example a build machine that holds
  the image key. A digest that was swapped on the way to the person or script that submits is refused, first by the
  customer's own tool, then by the Agent.
- There is no revocation of an image key. Revocation is an open question (Q4). Until it is decided, a stolen image
  key can sign images that a policy accepts. The customer must rotate the key and change the policy.

**Enforcement and the test stack.** Enforcement (stage 2) is a code path behind its own switch. Nothing in the code
stops a real provider from turning that switch on. For v4.0 the proof of enforcement is a test-stack suite only:
with enforcement on, a correctly signed image runs, and each of these is refused with its own reason, each with its
control (the same spec signed by the right key runs): no signature, a signer the spec does not name, and a signature
made for another digest. The suite reads the Agent's reason, not only that nothing ran. It also shows that a provider
that does not enforce refuses the policy, and that a stop gives the money back as written above. Turning enforcement
on for a real provider needs its own decision. This amendment changes the stage 2 gate in §7 for the test stack only:
the test-stack proof does not wait for stage 1 data. Real providers stay report-only until stage 1 has data on a
three-provider network.
