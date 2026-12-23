# Object storage, tenant side (ADR-068)

`tenantctl object` stores encrypted objects on storage nodes that providers run inside their Agent ([setup](provider-agent.md#storage-node-adr-068), [design](../docs/adr/068-storage-nodes-and-encrypted-objects.md), issue #58). It is meant for test networks: **no node promises to keep anything** and nothing is paid. Keep your own copy of whatever you cannot lose.

## Set up once

```bash
tenantctl secrets init --root root.seed                  # the secrets root, if you have none
tenantctl object keygen --root root.seed --out storage.key   # the storage client key, recovered with the root
tenantctl object key --key storage.key                   # its public half: ask each node operator to list it
```

`keygen` derives the storage client key from the secrets root, so the root recovers it. A key made with `tenantctl keystore new` works too, but it must then be backed up beside the root. Never use your wallet's keystore.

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
- The index is authenticated with a key derived from the secrets root: each entry, and the whole file with the nodes it names, the blobs `prune` would delete and the file's name. An index that was edited, renamed or made without the root is refused by every command that takes `--root`, and every command that writes it does. `ls` and `audit` also run without it, and then say `not verified`. **An older copy of the same index is still accepted**: nothing outside the file says which is the latest. An index written before this needs `tenantctl object seal --index index.json --root root.seed` once: it lists everything the index names and asks before authenticating it.
- `rm` removes the object's key from the index, then asks the holders to delete. **An older copy of the index, such as your backup, still holds the key**: with it, a copy a node kept can still be read. To be sure nothing can be, make a new backup and destroy the old ones.
- A holder that did not confirm a deletion, or an upload that was interrupted, is remembered in the index. `prune` asks again, so that the bytes stop counting against your quota.
- A `get` that is killed outright leaves a partial plaintext file `.download-*` beside `--out`.
- The S3 gateway writes what it is about to send to a private temporary directory beside the bucket indexes and deletes it after the answer. Deleted is not overwritten: the plaintext may stay on the disk until the space is reused, so keep that disk encrypted.

## Let one reader read some objects (read grant)

Another key can read named objects, read only, until a date ([ADR-068 Amendment 1](../docs/adr/068-storage-nodes-and-encrypted-objects.md)): for example the Agent that runs one of your private images. Once per storage key:

```bash
tenantctl object grant-key --key storage.key   # creates storage.key.mldsa and prints the grant key id
```

Ask each node operator to list that id as your `grant_key_id` ([node setup](provider-agent.md#storage-node-adr-068)). Then, for each lease:

```bash
tenantctl object grant $base --root root.seed \
  --lease <lease id> --account <account of the lease> \
  --name <object> --name <object> --out read.grant
```

- The lease is read from `--chain`: it names the reader, which is the Agent of its provider (the registered key; `--reader` makes the command check it), and it must still be running.
- `--account` is the account that holds the lease, and the command refuses a lease of any other: your wallet's (`tenantctl account`) for a lease you signed. A workload submitted through the Control Plane is held by its custodial account, so for it the check cannot tell one tenant's lease from another's: check the lease number. The command prints the provider and the consumer of the lease.
- The grant expires after `--ttl`, at the end of the lease at the latest and 30 days at most. Without `--ttl` it lasts the shorter of 24 h and what is left of the lease. Only the holder of the reader's key can use it, and never to write or delete.
- **A grant cannot be withdrawn**, and what a reader has downloaded stays with them. A node also checks the lease at each read: once the lease is over, it serves nothing more, whatever `--ttl` said. A node serves at most four times the bytes named, counted again after a restart, until the grant expires or its operator removes your `grant_key_id`.
- The file does not contain the data keys: without them the reader gets ciphertext. Passing them sealed to the reader is the work of the client that deploys the workload, not of this command.
- Keep `storage.key.mldsa` with `storage.key`. It is not encrypted, even when the key is a password-protected keystore. It signs nothing without the storage key. If you lose it, run `grant-key` again and give operators the new id.
- The genesis hash in the grant is read from `--chain`; `--genesis` makes the command refuse any other.

## Upgrading

The object index is now authenticated as a whole, not only entry by entry. For an index made by an earlier `tenantctl`:

1. **`object rm`, `object prune` and `object repair` now need `--root root.seed`**, because they write the index. Scripts that call them must add it.
2. Run `tenantctl object seal --index index.json --root root.seed` once on each index, the S3 gateway's `<buckets>/<bucket>.json` included. It lists what the index names and asks before authenticating it. Until then every command that takes `--root`, and the gateway, refuses the index.
3. Keep an index under its file name: the tag covers it. To restore a backup, put it back under that name.
4. An older `tenantctl` that writes the index drops the tag, and step 2 is needed again.

