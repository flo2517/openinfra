# Object storage, tenant side (ADR-068)

`tenantctl object` stores encrypted objects on storage nodes that providers run inside their Agent ([setup](provider-agent.md#storage-node-adr-068), [design](../docs/adr/068-storage-nodes-and-encrypted-objects.md), issue #58). It is meant for test networks: **no node promises to keep anything** and nothing is paid. Keep your own copy of whatever you cannot lose.

## Set up once

```bash
tenantctl keystore new --out storage.key   # the storage client key: never your wallet's keystore
tenantctl object key --key storage.key     # its public half: ask each node operator to list it
tenantctl secrets init --root root.seed    # the secrets root, if you have none
```

## Use

```bash
chain=http://127.0.0.1:9944                # your own node; a remote one needs --trust-rpc
nodes=<account>@<host>:<port>,<account>@<host>:<port>,<account>@<host>:<port>
base="--index index.json --key storage.key --chain $chain"

tenantctl object put    $base --root root.seed --nodes $nodes --name report --file report.pdf
tenantctl object get    $base --root root.seed --name report --out report.pdf
tenantctl object ls     --index index.json
tenantctl object audit  $base --name report
tenantctl object repair $base --root root.seed --nodes $nodes --name report
tenantctl object rm     $base --root root.seed --name report
tenantctl object prune  $base --root root.seed
```

An S3 client can use the same storage through a gateway on your machine: see [S3 compatibility](../docs/s3-compatibility.md).

- `<account>` is the provider's account. The client reads that account's key from the finalized registry and accepts no other certificate; a suspended or removed provider is refused.
- `put` writes three copies on three accounts and succeeds with two. Objects are at most 256 MiB. A node gives an upload 15 minutes, so a 256 MiB object needs about 2.4 Mbit/s for each copy. A download that runs past that bound is finished one leaf at a time.
- **Back up the index.** It holds the only copy of each object's wrapped key: without it the objects are lost, even with the secrets root.
- Nodes see ciphertext, its padded size, your storage public key and your address.
- `audit` asks each holder for one random part of the object. It catches a lost copy, but a partly damaged one only by chance. `repair` reads every copy in full, and replaces those that are missing or wrong.
- The index is authenticated with a key derived from the secrets root: each entry, and the whole file with the nodes it names, the blobs `prune` would delete and the file's name. An index that was edited, renamed or made without the root is refused by every command that takes `--root`, and every command that writes it does. **An older copy of the same index is still accepted**: nothing outside the file says which is the latest. An index written before this needs `tenantctl object seal --index index.json --root root.seed` once: it lists everything the index names and asks before authenticating it.
- `rm` removes the object's key from the index, then asks the holders to delete. **An older copy of the index, such as your backup, still holds the key**: with it, a copy a node kept can still be read. To be sure nothing can be, make a new backup and destroy the old ones.
- A holder that did not confirm a deletion, or an upload that was interrupted, is remembered in the index. `prune` asks again, so that the bytes stop counting against your quota.
- A `get` that is killed outright leaves a partial plaintext file `.download-*` beside `--out`.
- The S3 gateway writes what it is about to send to a private temporary directory beside the bucket indexes and deletes it after the answer. Deleted is not overwritten: the plaintext may stay on the disk until the space is reused, so keep that disk encrypted.
