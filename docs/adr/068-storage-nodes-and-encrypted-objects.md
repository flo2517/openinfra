# ADR-068: Storage nodes and encrypted objects, first slice of #58

## Status

Accepted (by the repository owner, 2026-12-21, via the project's decision card, as written, including the
two corrections to ADR-055). It authorizes slices 1 to 3 of §9 and nothing else. Refs #58.

Amended by [Amendment 1](#amendment-1-a-read-grant-for-an-agent-that-runs-a-tenants-image-accepted-2026-12-22-by-the-repository-owner)
(2026-12-22): a tenant may let one Agent read named blobs, for a limited time (§3, §5).

**Numbering note.** `065` is taken by the mesh proposal, `066` and `067` by the serverless proposals that
were open when this was written.

It settles, for the first slice of [ADR-055](055-object-and-block-storage.md) only, parts of its gates
G1 (storage-node protocol), G2 (retention proof, tenant-run part), and G8 (protobuf surface), and the
payload framing that ADR-055 §3 requires before code. Gate G3 (tenant key custody) is met by
[ADR-051](051-tenant-secrets-and-key-management.md), accepted the same day as ADR-055. It also corrects
ADR-055 in two places (§4 and §8 below).

## Context

ADR-055 accepted the design of decentralized object storage but authorizes no code. Snapshots (ADR-057)
and managed databases (ADR-058) wait for it.

Read from the source at `07de3ad`:

- No storage node, object store or client exists. The Agent's only listener serves the Control Plane.
- The tenant key hierarchy of ADR-051 is implemented in `control-plane/internal/tenantsecrets` (X-Wing
  secrets root, per-version data keys, ChaCha20-Poly1305).
- The hybrid HPKE construction is implemented in `control-plane/internal/hybridkem`.
- `pallet-provider-registry` stores a 32-byte Ed25519 `public_key` and a status for each provider account.
  It stores no network address.

## Decision

### 1. Scope of the first slice

A tenant can put, get, list, delete and audit an encrypted object on storage nodes run by providers, with
the Control Plane stopped. It is for test networks: there is no payment, and a node serves only the
tenants its operator lists.

The slice adds **no runtime change, no chain write, no database and no Control Plane code**.

### 2. The storage node is part of the Provider Agent

- A new crate, `provider-agent/crates/agent-storage`, served by `agent-cli start` when
  `storage.enabled = true`. The default is off.
- It listens on its own port, apart from the Control Plane's Agent gRPC service.
- The operator sets a total quota, a quota per tenant key, a maximum blob size and a maximum number of
  concurrent streams. Exceeding one is an explicit `RESOURCE_EXHAUSTED` error.
- The unused part of the storage quota is subtracted from the storage capacity the Agent advertises, so the
  same disk is not offered twice.
- Blobs are plain files under `<storage directory>/blobs/<tenant_key>/<blob_id>`, by default beside the
  Agent's state directory. The file system is the
  index. A file of leaf hashes beside a blob is a cache, rebuilt from the blob.
- A write goes to a temporary file, is verified against `blob_id`, is synced, then renamed. A failed or
  partial upload leaves nothing behind.

### 3. Transport and authentication

- A new protobuf package, `openinfra.storage.v1`, with a `StorageNodeService`: `PutBlob` (client stream),
  `GetBlob` (server stream), `ChallengeBlob` and `DeleteBlob`. No existing message changes. The consumers
  are the new Rust crate and a new Go tenant client.
- TLS 1.3 only, X25519MLKEM768 or X25519, Ed25519 certificates only, both sides authenticated
  (ADR-048). There is no certificate authority and no Control Plane certificate.
- **Node identity.** The node presents a self-signed certificate over its identity key. The client accepts
  it only if that key equals `public_key` of the named provider account in the **finalized** provider
  registry, and the provider is not `Suspended` or `Removed`. A chain read that fails is a refusal.
- **Tenant identity.** The client presents a self-signed certificate over a storage client key, an Ed25519
  key kept in the tenant keystore and independent of the wallet key. The node accepts only listed keys.
  Blobs are namespaced by that key, so one tenant cannot read or delete another's.
- **Addresses.** The tenant configures each node as `<account>@<host>:<port>`. No address goes on chain
  (ADR-045 §4). Discovery is #56, under ADR-020.
- TLS authentication here is Ed25519 only, as on the Control Plane to Agent link today. Composite
  authentication follows ADR-050's later stages. Confidentiality does not rest on it: §4 does that.

### 4. Object format

- Each object gets a random 16-byte `object_id` and a random 256-bit data key.
- The plaintext is padded with zeros to the next power of two, at least 64 KiB. The true length is kept in
  the tenant's index only. The first slice accepts at most 256 MiB of plaintext.
- The padded plaintext is cut into chunks of 1 MiB minus 16 bytes, so each sealed chunk is at most 1 MiB.
  Each is sealed with ChaCha20-Poly1305. The nonce is the chunk counter (11 bytes, big endian) followed by a
  last-chunk byte, which is safe because a key seals one object. The associated data is
  `openinfra-object-chunk-v1\0 ‖ object_id`, so a chunk cannot be moved, truncated or reordered.
- The blob is the sealed chunks, concatenated, with no header.
- `blob_id` is the Merkle tree hash of the blob over 1 MiB leaves, with the leaf and node prefixes of
  RFC 6962 and SHA-256. A client verifies each chunk as it arrives, and a later proof scheme needs no new
  identifiers. This is the "chunk tree" form that ADR-055 §2 allows.
- The data key is wrapped to the tenant secrets root (ADR-051 §2) with HPKE X-Wing, info
  `openinfra-object-wrap-v1\0 ‖ object_id`.

**Correction to ADR-055 §3.** ADR-055 says the wrapped key "is stored with the ciphertext". It also says
(§5.5) that erasure destroys that wrapped key while nodes may keep the ciphertext for ever. Both cannot
hold: a node that keeps the wrapped key keeps an object that the tenant's root can still open. Here the
wrapped key is kept **only in the tenant's index**, never on a storage node.

### 5. The tenant's index

In this slice the index is a local file on the tenant's machine, mode 0600, holding for each object its
name, `object_id`, `blob_id`, wrapped data key, true length and the nodes that hold it. Listing reads it.

Losing that file loses the objects, even with the root seed. The tool says so at first use. The replicated,
encrypted manifest and its signed on-chain pointer (ADR-055 §5.3) are the next slice and need a runtime
change, so they are **not** decided here.

### 6. Replication and errors

- `r = 3` nodes with distinct provider accounts, and a put succeeds once `w = 2` hold the blob (ADR-055
  open questions 1 and 3). With fewer, the put fails and the client deletes what it wrote, as far as it can.
- A put that reaches two nodes of three succeeds and reports `2/3`. `repair` copies the blob to another
  node. Nothing repairs itself in this slice.
- `get` tries the holders in turn. A bad chunk or an unreachable node moves to the next. Output is written
  to a temporary file and renamed only when complete and verified. If no holder can serve it, the command
  fails with an explicit error, never an empty file.
- `rm` first removes the index entry, which destroys the wrapped key, then asks each holder to delete. It
  names the holders that did not confirm.

### 7. Retention

This slice **promises no retention**. It gives the tenant an audit: `ChallengeBlob` returns one random leaf
and its Merkle path, which the client checks against `blob_id`. A node that lost a share of the chunks is
caught with that probability on each challenge. Validator-run challenges, on-chain outcomes and payment
stay in gates G2 and G7.

### 8. The S3 gateway runs on the tenant's machine

**Correction to ADR-055 §4.** A standard S3 client sends plaintext. A remote Portal that accepted it would
see plaintext, against ADR-055 §3. So the S3 surface is a gateway that the tenant runs
(`tenantctl s3 serve`), bound to loopback, holding the tenant's keys, with a locally generated access key
for SigV4. A Portal may only relay ciphertext through the storage protocol.

It serves the operations of ADR-055 §5 and its
[Amendment 1](055-object-and-block-storage.md) and answers `NotImplemented` to every other one. `ETag` is
`blob_id`. It has one local namespace per bucket name. Slice 3 shipped without byte-range reads or multipart
upload; ADR-055 Amendment 1 (2026-12-21) added both.

**Limit: the signature does not always cover the body.** The gateway verifies the SHA-256 of a body whenever
the client signs one, and every `x-amz-checksum-*` the client sends, but it also accepts `UNSIGNED-PAYLOAD`:
AWS clients use it by default for some uploads (the AWS CLI 2's `s3 cp`, boto3's multipart parts), and
refusing it would shut them out. Whoever obtains such a signed request can send it again with another body
within the 15-minute signature window. Getting one takes reading the machine's loopback traffic, which takes
administrator rights there, or listening on the gateway's port while the gateway is not running.

### 9. Slices

| Slice | Content | Needs |
|---|---|---|
| 1 | `openinfra.storage.v1`, `agent-storage`, node configuration | this ADR |
| 2 | Go client and `tenantctl object put/get/ls/rm/audit/repair`, E2E suite with three nodes | this ADR |
| 3 | Loopback S3 gateway and the compatibility document | this ADR |
| 4 | Replicated encrypted manifest and on-chain pointer | a further ADR (G1, on-chain part) |
| 5 | Validator challenges, then payment | further ADRs (G2, G7) |

**Rollback.** Set `storage.enabled = false`. No other part of the system depends on the node. Blobs stay on
disk until the operator removes them.

## Kill test (ADR-043 §2)

Slices 1 to 3 use the chain (one finalized registry read), the tenant's client and storage nodes. No step
goes through a Control Plane. K1 holds: a node is an already registered provider that enables storage.
K3 holds only in part: the tenant chooses the nodes, as ADR-055 §4 allows, but the choice is not yet
committed on chain. That commitment is slice 4. Until then a third party cannot verify placement, so K9 is
not met.

## Threat model

| Threat | Mitigation in this slice | Residual |
|---|---|---|
| Node reads an object or its name | Client-side encryption, names never leave the tenant | Size class, access times, tenant storage key, IP address |
| Node alters, truncates or reorders | Merkle root and AEAD per chunk | None known |
| Node drops data | Three holders, audit, explicit error | Loss is found only when the tenant looks |
| Node answers audits from another node's copy | None | Accepted until G2 |
| Impostor node | TLS key pinned to the finalized registry | A compromised provider key |
| Stranger fills the disk | Listed tenant keys, quotas | A listed tenant can use its whole quota |
| Slow or huge upload | Size, stream and idle-time bounds | Bandwidth use by a listed tenant |
| Tenant loses the index or the root seed | Stated to the tenant | Permanent loss, no escrow |
| One operator runs all three nodes | Distinct accounts only | Accepted gap (ADR-012 §2) |

## Tests required

The ADR-055 tests that apply: round trip (1), silent loss (2), false possession claim (3), unavailable
holders (4), erasure (5), ciphertext only (7), tampered hybrid share (8), no X25519-only encryption (9), no
convergent encryption (10),
unsupported operation (12), ETag (13), Control Plane down (14), no database (27). Added here:

- wrong node key, unregistered, suspended or unreadable registry: refused;
- unlisted tenant key refused, and one tenant cannot get or delete another's blob;
- truncated, reordered and cross-object chunks fail;
- interrupted upload leaves no file;
- quota and size limits refuse with a named error;
- nothing written on a node contains the data key or its wrapped form;
- Go and Rust agree on `blob_id` and Merkle paths through shared vectors.

Tests 6 and 11 of ADR-055 need the Portal or the signed manifest, and wait for those slices.

## Consequences

- The Provider Agent gains a second listener, reachable by tenants. It is off by default.
- Nodes need a reachable address. Providers behind NAT cannot serve storage until the mesh (ADR-065,
  proposed) or a relay.
- ADR-055 §3 and §4 are corrected as stated above.
- A test network with three storage nodes is enough to start ADR-057's snapshot work after slice 2.

## Alternatives rejected

- **Kubo/IPFS as the node**, as in ADR-037. It adds a second peer network and identity system, its
  transports are not restricted to ADR-048's curves by default, and it gives no per-tenant authorization.
- **A separate Go service** like the mailbox. It would need its own identity and registration, where
  ADR-055 §4 has nodes join through their Agent.
- **Plain HTTP with signed requests**, as the mailbox does. It needs a new signature format and replay
  protection, and AGENTS.md makes protobuf the contract source.
- **Padmé padding** instead of powers of two. It costs less disk and reveals more about size. It can be
  revisited with measurements.

## Amendment 1: a read grant for an Agent that runs a tenant's image (Accepted 2026-12-22, by the repository owner)

Refs #58, #345. Points 4 and 6 and the costs were made precise the same day, after the security review of
the code and before it was merged: a grant ends with the lease at the latest, and the bounds on readers.
They were then tightened so that the node itself checks the lease, which is what "during the lease only"
means: the first version of this amendment let a grant outlive a lease that ended early. The signature
context moved to `v2` with it, so that a node built for the first version accepts no grant made since.

### Why

A node serves a blob to the storage key that wrote it, and the data keys are in the tenant's index only
(§3, §5). An Agent that runs a tenant's image ([ADR-077](077-image-layers-through-object-storage.md)) must
read that image's layers. Giving it the storage key or the index would give it everything the tenant stored.

### Decision

1. **The grant.** The tenant signs a statement that names: the chain (genesis), its storage key, the
   reader's key (the Agent's identity key), the lease, an expiry, and the blobs (identifier and sealed size).
   It is signed with the composite of ADR-050 §1: the Ed25519 storage key and an ML-DSA-65 key kept beside
   it, under the context `openinfra/storage-read-grant/v2`.
2. **The operator's part.** A tenant entry of the node's configuration gains an optional `grant_key_id`,
   the BLAKE2b-256 of the tenant's composite public key. Without it the node refuses every grant of that
   tenant. It is the anchor for the post-quantum half, since TLS authentication here is Ed25519 only (§3).
3. **The read.** The Agent connects with its own key and presents the grant with each `GetBlob` or
   `ChallengeBlob`. The node serves the call only if the grant's reader is the key of the connection, the
   tenant is listed with that grant key, both signature halves verify, the expiry is in the future and at
   most 31 days ahead by the node's clock, the blob is in the grant and the grant's lease runs (point 6).
   `PutBlob` and `DeleteBlob` take no grant. Nothing is stored on the node.
4. **Bounds.** A node serves under one grant at most four times the bytes it names (counted in memory, so a
   restart resets it). Readers have their own connection and call limits, so that they do not use up the
   tenant's. A reader's connection has 5 seconds to show a valid grant, and when the places are taken a new
   one replaces the oldest that has shown none. An address (IPv4, or an IPv6 /64) takes no more new places
   in 4 seconds than it may hold, and so does an IPv6 /48. A grant that is malformed, for another reader, under a key
   the node does not list or badly signed ends the connection it came on. A connection whose grants have
   stopped getting anything is closed after 16 minutes.
5. **Data keys.** The keys of the granted objects travel in a sealed part of the workload spec that only
   the lease's Agent opens, under the spec commitment with the image's layer list. The Agent uses them to
   decrypt. They are never mounted in the workload and never put in its environment.
6. **Life of a grant.** A grant holds only while its lease runs. Two places check it.
   - **The tenant's tool**, before it signs, reads the lease on the chain. It refuses a lease that does not
     belong to the account the tenant names, takes the registered key of the lease's provider as the
     reader, refuses a lease that is over or disputed and an expiry past its end (less a margin of 20
     blocks, counted from the best block, so that late finality does not lengthen it), and by default makes
     the grant last the shorter of 24 hours and what is left of the lease.
   - **The node**, at each call under a grant, reads the lease through its Agent's chain source (ADR-044 §2,
     `pallet-lease::Leases`). The grant's chain must be that chain, the lease must be Created or Active on
     the finalized head, the newest block the source knows must be before its end, and its provider must be
     the reader's key. That compares the lease's provider account with the key: an Agent's account is its
     identity key (ADR-044 §1.2), and where the registry names another key the node refuses. Once an
     Agent has rotated its key (ADR-049 Amendment 6), the node compares the reader with the account's
     present key on the finalized chain: a rotation ends the grants that name the old key. The provider's
     status is not looked at. An answer is reused for 6 seconds, a failed read for 1. The node refuses
     when it has no chain source (`chain_mode = off`), when the read fails and when the source is not
     ready (another runtime version, finality too far behind). A node's operator who wants to serve grants
     therefore runs the Agent with `chain_mode = verify` or `pull`.

   So a lease that ends early (stopped, disputed) ends the grant, once that is finalized and the 6 seconds
   have passed. A call already started finishes. A node that verifies `v2` makes this check; one that
   does not check cannot verify a grant the tools make. The Agent checks that the grant's chain and lease are the ones it
   serves. A renewed lease needs a new grant. At the end of the lease the Agent deletes its copies and the
   keys.

### What it costs

- **The provider keeps what it was given.** Once delivered, it has the image and its data keys. The expiry
  and the deletion at the end of the lease limit later reads and traffic, not what the provider knows.
- A grant that leaks is useless without the reader's private key.
- A node that lists a `grant_key_id` and reads the chain accepts TLS connections from keys it does not
  know, within the reader limits. A reader's place is protected only once a first read has been served
  to it, so after the node has read the lease on the chain: until then enough newcomers can push it out,
  and how well it is protected depends on how fast that read of the chain is. It delays an image fetch.
  Tenants' own calls are not affected.
- Everyone in one IPv6 /48 shares its bounds. A hosting company can put different customers in the same
  /48, so a neighbour can use up a reader's share there. This is an accepted trade-off.
- The node now depends on its chain source for grants, and only for them: while the source cannot be read,
  no grant is served.
- "The lease runs" is what the node's source says: an operator who runs their own node, or a node that
  stopped following the chain within the finality bounds, decides what it sees. A provider controls its
  own machine in any case, and this check protects the tenant's blobs on other providers' nodes.
- There is no revocation of one grant: an operator ends all of a tenant's by removing its `grant_key_id`.

### Tests required

An expired grant, one too far ahead, another reader's key, a blob outside the grant, a changed grant, a
signature with either half wrong, a tenant without `grant_key_id`, an exhausted allowance, a lease that is
over or another provider's, and a node that cannot read the chain are refused;
a grant never allows a write or a delete; Go and Rust agree on the signed grant through shared vectors.

## Amendment 2: a write grant for an Agent that stores a tenant's logs (Accepted)

Refs #343 (the sink of [ADR-053](053-tenant-logs-metrics-alarms.md) Amendment 4), #58.

Accepted on 2026-12-25 by the owner, who answered yes to the question put to him in the project chat. Point 1 names the node choice: the tenant's tool chooses the nodes, at least two, and at most one of them is the lease's own provider.

### Context

The Agent seals observation batches under the tenant's observation key and has to store them on storage
nodes. A node takes a write only from a tenant key it lists, which the Agent does not hold. The tenant's
object index is on the tenant's machine (§5), so the tenant also cannot name what the Agent wrote, and the
logs matter most when the provider is gone.

### Decision

1. **The grant.** The tenant signs, with the composite of its storage key and an ML-DSA-65 key (context
   `openinfra/storage-write-grant/v1`), a fixed layout with little-endian integers: `"OIWG"`, version 1,
   genesis [32], lease u64, agent [32] (the provider account key the writes come from), streams u8
   (stdout 1, stderr 2, metrics 4), maximum bytes per day u64 and in total u64, expiry as a finalized
   height u64, node count u8 (at most 3), node accounts [32] each. No trailing bytes.
   The tenant's tool chooses the nodes. It names at least two, and at most one of them is the lease's own
   provider; the Agent opens no session with fewer than two. An account is not an operator: the tenant picks
   nodes it knows to be run by different people.
2. **Scope.** A node takes a grant only from a tenant it lists with the matching `grant_key_id`, only when
   the grant names that node's account and no account twice, and only over a connection authenticated with
   the agent key it names. That key is the account's present key on the finalized chain. It covers `observation/<lease>/<stream>/<segment>/<leaf>` of an allowed stream,
   where the leaf is `<20 digits>.sealed` or `head-<20 digits>-<20 digits or none>.head`. It gives no
   right to read, delete or replace.
3. **Lease and expiry.** At each put the node reads the lease on the finalized chain: its provider is the
   agent, and the finalized height is below both the grant's expiry and the lease's recorded end plus
   1,200 blocks. A node that cannot read the chain refuses, and the writer retries.
   The grant's expiry is a finalized block height, compared with the finalized height at each use by the
   Agent and by the node; the mailbox part's `not_after` only sets how long the mailbox keeps the part and
   which part is newest, so a part still live by its clock does not extend a grant that has expired.
4. **Names and limits.** Names and counts are per storage key and lease, and the bytes also count against
   that key's quota on the node. A day is a fixed window of 28,800 finalized blocks, so up to twice the
   day limit can be written across a boundary. The name is on disk before the put is acknowledged, and the
   counts are read back from the names, so a restart resets neither. The name is on disk before its bytes
   are put in place, so the node holds no granted bytes without a name. A write counts what it takes on
   disk, its bytes and its leaf caches in whole 4 KiB blocks, as the quota does. The names a node keeps for
   one storage key are bounded, and their journals count against its quota. The same bytes under a held name
   succeed, with the height of the first acceptance, and are not counted again. Other bytes are refused.
5. **Finding the logs again.** With its storage key, the tenant lists its names under a prefix that starts
   with `observation/<lease>/`: at most 1,000 per page with a start-after cursor, ten pages a minute. Each
   entry has the blob id, the size, the finalized height of acceptance and whether the node still holds
   the blob. An entry stays when its blob is deleted. Contents are read with `GetBlob`, as for any blob.
6. **What the reader does.** It asks every node its grant names and takes the union. The same name with
   different bytes on two nodes is a fork, and both are kept. A batch found on one node only is accepted
   if its signature verifies. The writer also stores a signed head at a fixed pace, with or without
   activity, so that silence is a stored fact. Before its first batch a run writes one start head, which
   covers no batch and is written once per run (SG18). A stream that started and wrote nothing is then
   "started, silent", not "no head at all".

### What it does not give

- **A listing cannot prove completeness.** A node can leave entries out; the chain of batches, the signed
  heads and the union over nodes limit this and do not remove it.
- **No retention** is promised (§7).
- A grant cannot be withdrawn before it expires. An operator ends all of a tenant's by removing its
  `grant_key_id`.
- A node now depends on its chain source to take logs: while it cannot be read, they wait on the Agent,
  whose buffer is bounded.

### Tests required

A name outside the lease, the streams or the grammar, another writer's key, an unlisted or altered grant,
a grant that does not name the node, a day or total limit, an expiry, a lease past its margin and a chain
that cannot be read are refused; the same bytes succeed once and other bytes conflict; the names and
counts survive a restart; a listing pages, is rate limited and keeps the entry of a deleted blob.
The bytes of a grant, its verdicts and the name forms are fixed in `sdk/vectors/storage-write-grant.json`,
which the node and the writer are both held to.

## Amendment 3: finding storage nodes by signed records (Accepted 2026-12-23, decided by the coordinator under Florian's delegation for technical ADRs)

The decision: a provider that wants its storage node to be found signs its address and puts it in
mailboxes, off chain, as ADR-013 amendment 1 does for the Agent's address. There is no DHT, no search by
place or latency (#56 stays behind ADR-020), no runtime change and no automatic placement: the tenant
still chooses its nodes.

### Why

§3 leaves a tenant to learn `<account>@<host>:<port>` out of band, so `put` and `repair` work only with
nodes someone told it about, and a node whose address changes looks lost although it is fine.

### The record

All integers are big-endian. The Ed25519 signature covers the domain followed by the body.

| Part | Encoding |
|---|---|
| domain (signed, not sent) | `openinfra-storage-record-v1\0` |
| format_version | u32, 1 |
| chain_genesis | 32 bytes |
| provider_account | 32 bytes |
| provider_public_key | 32 bytes, the key that signs |
| signed_at | u64, unix seconds, at most 60 s ahead of the reader's clock |
| address | u32 length, then 1 to 256 bytes of printable ASCII, `host:port` |
| signature | 64 bytes |

At most 1024 bytes, no trailing bytes, valid for 86,400 s, ordered by `signed_at`. It carries no
capacity, price or place: all would be the provider's own claim. It names the account as well as the key,
and a reader refuses a record whose key is not the account's **present** key in finalized state, so a
record signed with a rotated key is worth nothing. The provider must be Verified or Active. The address
follows ADR-013 amendment §5: public unicast only, outside the development switch.

### Mailboxes

`PUT` and `GET /storage-records/{account}`, admitted as endpoint records are (30 PUT a minute per source,
at most 4096 records, in memory), and only when the mailbox runs with `--storage-records`.
`GET /storage-records?after={account}&limit={1..256}` lists them in account order, with `next` while there
are more, and `complete: false` while the mailbox has not been able to take records for the whole warm-up
or is full. A missing record is a 404 only once the mailbox could have taken that account's record, under
its present key, for the warm-up, and a 503 before. A source gets at most 120 reads a minute. A mailbox
cannot forge or change a record. It can withhold one or serve an older valid one.

### The node

It publishes only when `storage.enabled` is set **and** `storage.advertised_address` is. The default
publishes nothing. **A published address is public for good**: anyone can read it and keep it, and
expiry does not take it back. The operator's documentation says so where the setting is described. The
Agent does not start with an address to publish that no tenant would dial (private, loopback,
link-local), unless `storage.allow_private_address`, for a test network, is set.

### The tenant

- A command, run by the tenant, asks each mailbox, verifies each record as above, applies the address
  rules of ADR-013 §5 **before** it dials (one lookup, the checked address is the one dialled, nothing is
  followed elsewhere), and probes a bounded number of nodes at a time with a short timeout, using the
  tenant's storage key. It prints those that accept the tenant.
- A provider can sign a third party's address. A run therefore contacts each `ip:port` **once**, however
  many accounts name it, and at most 256 addresses in all. It says when it stops at that limit. An
  address looked up for a moved holder that does not answer is not tried again for that holder for a
  day, which is as long as a record lasts; it can still be tried for another holder. In one pass, one
  `ip:port` is tried at most 8 times without an answer; a process that makes no passes starts over after an
  hour.
- When mailboxes disagree, do not answer or say their list is incomplete, the command says so. It never
  shows a short list as a whole one.
- A holder that does not answer at its indexed address is looked up by account. The index takes the new
  address only after the node there has answered with the account's key **and** proved it still holds the
  copy. **The index keeps the record's `signed_at` beside the address it took from it, and publishes it
  with the list (ADR-074)**, so that no record that is not newer replaces that address, here or on another
  of the tenant's machines.
- A moved address is the command's change to the index, not the tenant's: it never stops a later
  publication, and never causes one by itself, so a node that keeps moving costs no fee. The next
  publication made for another reason carries it; until then another machine finds the node the same way.

### What it costs

- An operator who publishes makes `key -> address` public. A tenant that probes shows each node its IP
  address and storage public key.
- Only Verified or Active providers are listed. Both take a governance decision, which is what bounds
  flooding; a Verified provider has not necessarily posted a bond. Three accounts are still not three
  independent operators.

### Slices

1. The record (Go and Rust, one shared vector) and the mailbox routes.
2. The node's publication, off by default, and its documentation.
3. The tenant's command and the lookup of a moved holder, with an end-to-end step.

## Amendment 4: a write grant for an Agent that uploads a snapshot's objects (Proposed)

Refs ADR-057 Amendment 3 (the object form) and its correction on who uploads, #58 and #343.

Status: **Proposed**. Nothing here is implemented, and no grant of this kind may be issued or accepted until the owner decides. The owner's decision covers the scope, the expiry rules, the limits and who pays. The reviewers read this text before the owner does.

### Context

When a provider holds a tenant's volume, only the Agent has the data, so the Agent uploads the snapshot's sealed chunks (ADR-057 Amendment 3, correction). Amendment 2 of this ADR covers only the logs: names under `observation/<lease>/`, the streams stdout, stderr and metrics, and no other kind of write. A snapshot write does not fit that scope, so it needs its own grant kind.

### Proposed decision

1. **The grant is its own signed object.** The order of ADR-057 Amendment 4 names the genesis, the provider, the lease, the volume, the snapshot, the sequence, the consistency, the expiry and the wrapper hash. It names neither the storage nodes nor any limit, so the grant is a separate object. The tenant signs it with the composite of its storage key and an ML-DSA-65 key, as in Amendment 2 §1, under the context `openinfra/storage-snapshot-grant/v1`. Its layout is fixed and little-endian: `"OISG"`, version 1, genesis [32], lease u64, agent [32] (the provider account the writes come from), snapshot id [32], order sequence u64, expiry as a finalized height u64, maximum objects u32, maximum bytes u64, node count u8 (at most 3), node accounts [32] each. There are no trailing bytes. The grant's expiry is at most the order's expiry. A node takes the grant only for the snapshot and sequence it names. At least two of the named nodes are not run by the provider, so that the snapshot survives the provider; the tenant's client refuses a grant that names only the provider's own nodes. This is the rule Amendment 2 applies to logs.
2. **Writer.** A node takes a grant only from a tenant it lists, with the matching `grant_key_id`, and only when the grant names that node's account and no account twice. It takes the write only over a connection authenticated with the agent account's present key on the finalized chain. A node that cannot read the chain refuses, and the writer retries, as Amendment 2 §2 and §3 do.
3. **Names.** The grant covers only `snapshots/<snapshot_id>/chunks/<index>` for the snapshot it names. The index is the chunk's index in the snapshot's summary, canonical decimal without leading zeros, and below the grant's maximum objects. The manifest and signature names under the same snapshot are outside the grant, and this grant does not write them.
4. **Write only, no overwrite.** The grant gives no right to read, list, delete or replace. A name, once accepted, is never replaced. The same bytes under an accepted name succeed and are not counted again; other bytes are refused. The tenant reads the snapshot with its own storage key (see 5), not with this grant.
5. **The object form.** Each chunk is one sealed chunk of the snapshot's summary, stored as it is with the ordinary put under its name `snapshots/<snapshot_id>/chunks/<index>`, as in ADR-057 Amendment 3's alternative (a). Each chunk is 256 sealed blocks, 1,052,672 bytes, and every chunk but the last has that size. The last chunk may be smaller than the node's minimum of 65,552 bytes. It is then padded with random bytes to that minimum. The summary records each chunk's ciphertext length, so the tenant reads only that many bytes and the padding is never read as data. The tenant's storage key lists and reads `snapshots/<snapshot_id>/chunks/`, in addition to the `observation/` prefix that Amendment 2 §5 lists. The Agent cannot list or read it. No second key is wrapped per chunk, and the return does not carry object ids, blob ids or wrapped keys. ADR-057 Amendment 3 names `objects/<n>` for a 63-chunk packed object; that text is corrected to this name in the same change, before this amendment is accepted.
6. **Lease and expiry.** At each put the node reads the lease on the finalized chain, as Amendment 2 does for logs: the lease's provider is the agent, and the finalized height is below both the grant's expiry and the lease's recorded end plus 1,200 blocks. The writes of a snapshot end at the grant's expiry. A grant cannot be withdrawn before it expires, as Amendment 2 says. Its expiry is at most 14,400 finalized blocks (12 hours at the 3-second block time) above the finalized height at the put, which the node can check.
7. **Limits.** The grant names a maximum number of objects and a maximum number of bytes for the snapshot, and the node refuses a write past either. Each object is checked against the limit before it is stored.
8. **Quota.** The bytes count against the storage key's quota on the node, as the logs do. A name is on disk before its bytes are put in place, so the node holds no granted bytes without a name.

### Open for the owner

- **Who pays for the space.** Option A: the tenant pays, and the bytes count against the tenant's quota on each node the grant names. This is the same as the logs today. Option B: the provider's storage payment (ADR-081) covers the bytes, and the tenant pays the provider for the snapshot. Recommended: option A, since it needs no new payment path. The owner decides; nothing is priced here.
- **Whether the scope goes into v1.** Recommended: yes, for the write only: the provider's Agent uploads the chunks of its own snapshot order. The grant limits writing, not restoring. The tenant's client can restore a snapshot on any provider, the same or another (ADR-057 Amendment 3). What stays out of v1 is a provider fetching the chunks from a storage node by itself, without the tenant.
- **Whether the grant is one kind or a second scope in Amendment 2.** Recommended: its own kind, so a logs grant can never write a snapshot name and the reverse.

### Open before the code (not before this text)

- **Padding must be stable.** The random padding of a small last chunk is fixed once, by the Agent, when it seals the chunk, and kept with the chunk. A retry after a restart sends the same bytes; otherwise the same name carries other bytes and is refused for good. The padding is not derived from the lease or the node.
- **Counts survive a restart.** The object and byte counts are kept per storage key and snapshot, over all grants for it, on the node, and read back at start, as Amendment 2 §4 does for logs.
- **ADR-057 Amendment 3.** Its name `objects/<n>` and its 63-chunk packing are corrected to the name and the form above, in the same change, before this amendment is accepted.

### Consequences

- A provider's Agent can write a tenant's snapshot objects without holding the tenant's key, and only for one order.
- A node that does not list the grant's key refuses the write, as it does for logs.
- Until the owner decides, a volume on a provider cannot be snapshotted; the Agent refuses the order.

## Amendment 5: a storage node follows a customer's key (Accepted, 2026-12-26)

Status: **Accepted** by the repository owner on 2026-12-30. Merged with the code that uses it (slice 2).

**Why.** An operator lists a customer by a key (`public_key` and `grant_key_id`). After a change of key (ADR-045 Amendment 12), the customer signs with another key. Without this amendment, the customer's logs would stop, and could not be read back, until every operator had changed its list by hand.

**Rule.** For a node that reads the chain, the listed `public_key` names an account, and the key in force for that account acts for it.

1. **Log grants (Amendment 2, point 2).** The account is the `consumer` of the lease that the grant names, read on the finalized chain, never an account taken from the grant. The node must list that account with a `grant_key_id`. The Ed25519 half of the grant's key must be the account's key in force at the same finalized head as the lease. The ML-DSA half must be the one the operator listed: the short id of the listed `public_key` joined to that half equals `grant_key_id`. So the operator changes nothing, and a customer who changes the key keeps the same ML-DSA key for grants.
2. **The customer's own calls** (put, read, list, delete). The key of the connection must be the key in force for a listed account. A replaced key is refused, also when it is the listed one. A listed storage key that is no account's key stays what it is.
3. **Read grants (Amendment 1).** The same rule for the key that signs: the key in force for a listed account, with the listed ML-DSA half, or a listed storage key that was never replaced.
4. **The replaced key's grants.** A log grant or a read grant signed by a replaced key is still taken until 28,800 finalized blocks after that key's own change, as the chain records it (`KeyHistory`), so that the logs and a restart do not stop while the customer signs again. A later change neither extends nor shortens it. The lease it names must be one of that account's own (`consumer`), and only the Agent it names can use it. It gives nothing else.
5. **One customer.** Names, quota and limits stay those of the listed account. A change of key gives no second allowance and hides no object.
6. **Reads.** The lease and the key are read at one finalized head. As in Amendment 1, an answer is reused for at most 6 seconds and a failed read for 1. A read that fails, or an entry that does not decode, is a refusal that the caller retries. It never means "never changed". So on a node that reads the chain, the customer's own calls now depend on the chain source too, and wait while it cannot be read.
7. **A node that does not read the chain** takes no grant (Amendments 1 and 2) and keeps to the listed keys: its operator changes the list by hand.
8. **Connections.** A node that reads the chain lets keys it does not list open a connection, within the limits of readers (Amendment 1, point 4), also when no customer has a `grant_key_id`. Once a call has shown that such a key acts for a listed account, its calls count against that account's limits.

**Tests required.** New key accepted and replaced key refused for each call of point 2, from the first finalized head that holds the change. A grant by the new key with the listed ML-DSA half is accepted; with another ML-DSA half, refused. The replaced key's grant is taken before 28,800 blocks and refused after, also after a restart and a second change. A replaced key's grant for a lease of another customer is refused. A listed storage key that is no account's key works as before. A failed read is refused. The quota is the same before and after the change. Logs written before the change are read with the new key.
