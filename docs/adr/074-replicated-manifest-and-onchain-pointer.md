# ADR-074: Replicated bucket manifest and on-chain pointer, fourth slice of #58

## Status

Accepted (by the repository owner, 2026-12-21, via the project's decision card, as written). Refs #58.

It settles the on-chain part of gate G1 of [ADR-055](055-object-and-block-storage.md), which is slice 4 of
[ADR-068](068-storage-nodes-and-encrypted-objects.md) §9, and ADR-055 open question 15. It changes one rule
of ADR-068 §4 (see §4 below).

## Context

With ADR-068 slices 1 to 3, the tenant's index is a local file. It holds, for each object, the name, the
identifiers, the wrapped data key and the nodes that hold it. A tenant who loses that file loses the
objects, even with the root seed. Two machines of one tenant cannot share a bucket. An older copy of the
file is indistinguishable from the current one.

ADR-055 §5.3 answers this with an encrypted manifest per bucket, stored as content-addressed ciphertext,
and a tenant-signed pointer with a monotonic sequence number. Its open question 15 recommends putting the
sequence and root hash on chain, subject to the cost under ADR-046.

## Decision

### 1. Publishing is explicit, one bucket at a time

- A bucket is one index file. `tenantctl object publish` seals it, stores it on storage nodes and records
  a pointer on chain. A bucket that is never published behaves exactly as in ADR-068.
- The wallet key signs the pointer. **The S3 gateway never holds it**: what an S3 client writes stays local
  until the tenant publishes. The command and the gateway say when a published bucket has unpublished
  changes.
- `tenantctl object pull` rebuilds an index from the chain and the nodes. `tenantctl object buckets` lists
  the published buckets of an account.

### 2. The manifest

- A protobuf message, `openinfra.storage.v1.BucketManifest`: bucket name, `bucket_id`, sequence, and the
  index entries. It is prefixed by its length.
- It is padded, chunked and sealed with the object format of ADR-068 §4, with a fresh 16-byte
  `manifest_id` in the place of `object_id`. The data key is
  `HKDF-SHA256(root seed, "openinfra-bucket-manifest-key-v1\0" ‖ bucket_id ‖ manifest_id)`, so the root
  alone opens it and no wrapped key has to be stored. This is symmetric encryption from a 256-bit secret;
  no new asymmetric construction is introduced.
- It is stored like any blob: three nodes of distinct accounts, two needed.
- `bucket_id = HMAC-SHA256(k, bucket name)`, with `k` derived from the root by HKDF under
  `openinfra-bucket-id-v1\0`. No bucket or object name goes on chain.
- A reader accepts a manifest only if the `bucket_id` and sequence inside it equal those of the pointer
  that named it. A pointer moved to an older manifest is therefore refused, whoever signed it.
- One manifest is at most 256 MiB, of the order of 100,000 objects. It is rewritten whole at each publish.

### 3. The pointer, in a new pallet

`pallet-storage`, at the next free pallet index:

```
Buckets: (tenant account, bucket_id) -> {
    sequence: u64, manifest_id: [u8; 16], blob_id: [u8; 32],
    holders: BoundedVec<AccountId, 3>, updated_at: BlockNumber, deposit: Balance }
```

- `set_manifest(bucket_id, sequence, manifest_id, blob_id, holders)`, signed by the tenant. The sequence
  must be 1 for a new bucket and the stored one plus 1 otherwise. There must be 2 or 3 distinct holders,
  each a registered provider that is not `Suspended` or `Removed`.
- `remove_bucket(bucket_id)` deletes the record.
- A new bucket holds a fixed refundable deposit under its own hold reason (ADR-046 §3), released on
  removal. Each publish pays the ordinary fee and overwrites one fixed-size record, so state does not grow
  with use. That answers the cost question of ADR-055 open question 15.
- No endpoint goes on chain (ADR-045 §4). The tenant supplies the addresses of the holder accounts.
- New calls and storage: `spec_version` and `transaction_version` both move, weights are benchmarked, and
  there is no migration. The Go constants are kept aligned.

### 4. Change to ADR-068 §4: wrapped keys reach storage nodes, sealed

ADR-068 keeps each object's wrapped data key in the tenant's index only. A published manifest contains
those keys, sealed a second time, and it is held by storage nodes. This weakens erasure, and the tool says
so at the first publish:

- against anyone without the root seed, nothing changes;
- against someone who holds the root seed, deleting an object is no longer final: a node that ignored a
  deletion and kept an old manifest and the old blob can serve both.

A tenant who needs deletion to be final does not publish that bucket, or rotates the secrets root and
destroys the old one.

### 5. Order of operations

- **Publish:** check that the local base sequence equals the chain's; upload the manifest; submit; wait for
  finality; record the new sequence locally; then delete the previous manifest. A failure at any step
  leaves the previous pointer usable.
- **Replace** in a published bucket keeps the replaced blob until the next publish, so the published
  manifest never names a blob the client itself removed. **`rm`** deletes at once, as ADR-068 §6 says,
  because the tenant asked for erasure; the published manifest may then name an object that is gone, and
  reading it fails explicitly.
- **Conflicts:** a publish on a stale base is refused. `pull` refuses to overwrite unpublished changes
  unless told to discard them. Nothing is merged automatically.
- **Rollback:** the client remembers the highest sequence it has seen and refuses a lower one. A client
  with no memory depends on the chain endpoint it reads, which is the tenant's own node, or one accepted
  with `--trust-rpc` (ADR-062 §4).

### 6. What recovery needs

The root seed, the storage client key, the account address, a chain node and the addresses of the holders.
Nodes serve a blob only to the storage key that wrote it, so the root alone is not enough. New storage
client keys are therefore derived from the root by HKDF (`tenantctl object keygen`). The derivation is one-way: a
storage key does not reveal the root. Keys created before stay valid and must be backed up with the root.

## Kill test (ADR-043 §2)

Publishing and recovering use the chain, the tenant's client and storage nodes. No step goes through a
Control Plane, and no database is added. For K3, the tenant now commits on chain to a manifest that fixes
the placement of every object. The commitment binds but is not public: a third party learns where the
manifest is, not where the objects are. Validator challenges (G2) need more, and a later ADR.

## Threat model

| Threat | Mitigation | Residual |
|---|---|---|
| Node reads names or keys | Manifest sealed under the root | Size class of the manifest |
| Node serves an old or altered manifest | `blob_id` from the chain, AEAD, sequence inside equals the pointer's | None known |
| Older pointer replayed | The chain accepts only the next sequence; the client remembers | After `remove_bucket` the sequence restarts at 1 |
| Stolen wallet key | It cannot forge a manifest | It can point at nothing or remove the bucket; objects stay on the nodes, recovery then needs an old index |
| Chain observer | Names never on chain | Account, number of buckets, how often each changes and which providers hold the manifest, permanently in block history |
| All manifest holders lost | Three holders | Publish again from the local index, or lose the bucket with the index |
| Stolen root seed | None | Reads every published object, including deleted ones a node kept (§4) |

## Tests required

- `replayed_manifest_pointer_rejected` (ADR-055 test 11), in the pallet and in the client;
- a manifest of another bucket or sequence than its pointer is refused;
- a stale publish is refused; an interrupted publish leaves the previous bucket readable;
- the bytes on a node contain no name, data key or wrapped key in clear;
- the deposit is held once and released on removal; invalid holders are refused;
- E2E, suite `95-object-storage`: publish, delete the index, `pull` with the Control Plane stopped, read back.

## Questions for the accepting reviewer

Each has the answer this ADR takes.

1. **Keys in the replicated manifest** (§4)? Yes, opt-in per bucket. Without them a lost index file still
   loses the objects, which is what this slice is for.
2. **Delegated publishing key** so the S3 gateway can publish by itself? Not now. It needs its own on-chain
   authorization and revocation.
3. **Sharding the manifest?** Not until a bucket approaches the limit.
4. **Derive the storage client key from the root** (§6)? Yes for new keys.
5. **Payment, retention promise, validator challenges, sharing between tenants?** Out of scope, as in
   ADR-068.

## Alternatives rejected

- **Pointer in the mailbox service.** A mailbox can withhold or serve an older pointer, and it is a server
  to run. The chain orders updates for free.
- **A manifest without keys.** It recovers names and placement but nothing readable.
- **The whole manifest on chain.** It grows with the bucket and publishes its size to everyone.
- **A signature inside the manifest instead of AEAD under the root.** The tenant is the only reader and
  writer, so there is no third party to convince.
