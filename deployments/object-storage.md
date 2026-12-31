# Object storage, tenant side (ADR-068)

`tenantctl object` stores encrypted objects on storage nodes that providers run inside their Agent ([setup](provider-agent.md#storage-node-adr-068), [design](../docs/adr/068-storage-nodes-and-encrypted-objects.md), issue #58). It is meant for test networks: **no node promises to keep anything** and nothing is paid. Keep your own copy of whatever you cannot lose.

## Set up once

```bash
tenantctl secrets init --root root.seed                  # the secrets root, if you have none (sealed under a passphrase: prompted twice)
tenantctl object keygen --root root.seed --out storage.key   # the storage client key, recovered with the root
tenantctl object key --key storage.key                   # its public half: ask each node operator to list it
```

`keygen` derives the storage client key from the secrets root, so the root recovers it. A key made with `tenantctl keystore new` works too, but it must then be backed up beside the root. Never use your wallet's keystore.

The derived key is always the same for one root. If it leaks, `keygen` only gives the leaked key back: make a new one with `tenantctl keystore new` and give operators its public half.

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
- `put` writes three copies on three accounts and succeeds with two. Each holder gets a ciphertext of its own, so one copy kept under three accounts no longer answers for all three ([ADR-080](../docs/adr/080-storage-possession-challenges.md), whose Amendment 1 lists where that does not hold: image layers keep one ciphertext, and a provider you grant a read can rebuild the copies). An object put by an earlier `tenantctl` has one ciphertext on its holders and stays readable; `object repair --reencrypt --name N` (or `--all`) with `--nodes` gives each holder its own, image layers excepted. It needs room for both forms on a node while it runs, a published bucket is published again afterwards, and read grants are issued again. An earlier `tenantctl` refuses an index or a manifest that lists such copies. Objects are at most 256 MiB. A node gives an upload 15 minutes, so a 256 MiB object needs about 2.4 Mbit/s for each copy. A download that runs past that bound is finished one leaf at a time.
- **Back up the index.** It holds the only copy of each object's wrapped key: without it the objects are lost, even with the secrets root, unless the bucket is [published](#publish-a-bucket-adr-074).
- Nodes see ciphertext, its padded size, your storage public key and your address.
- `audit` asks each holder for one random part of the object. It catches a lost copy, but a partly damaged one only by chance. `repair` reads every copy in full, and replaces those that are missing or wrong.
- The index is authenticated with a key derived from the secrets root: each entry, and the whole file with the nodes it names, the blobs `prune` would delete and the file's name. An index that was edited, renamed or made without the root is refused by every command that takes `--root`, and every command that writes it does. `ls` and `audit` also run without it, and then say `not verified` (so does `status`). **An older copy of the same index is still accepted**: nothing outside the file says which is the latest. An index written before this needs `tenantctl object seal --index index.json --root root.seed` once: it lists everything the index names and asks before authenticating it.
- `rm` removes the object's key from the index, then asks the holders to delete. **An older copy of the index, such as your backup, still holds the key**: with it, a copy a node kept can still be read. To be sure nothing can be, make a new backup and destroy the old ones.
- A holder that did not confirm a deletion, or an upload that was interrupted, is remembered in the index. `prune` asks again, so that the bytes stop counting against your quota.
- A `get` that is killed outright leaves a partial plaintext file `.download-*` beside `--out`.
- The S3 gateway writes what it is about to send to a private temporary directory beside the bucket indexes and deletes it after the answer. Deleted is not overwritten: the plaintext may stay on the disk until the space is reused, so keep that disk encrypted.

## Have a node challenged (ADR-080)

A commitment records on chain what a node holds for you, and validators then ask the node to prove that it still does. It is for test networks: nothing pays the node yet. The deposit is 10 per node and 3 for each change of size, returned 90 days later.

```bash
tenantctl object commit $base --root root.seed --nodes $nodes --wallet wallet.key --max-deposit <units>
```

- For each node of `--nodes`, the command downloads every object the index has on it, computes the terms of the commitment from those bytes, has the node record the same list, and proposes the terms on chain. The wallet pays the fee and a deposit; the command stops if the deposit is above `--max-deposit`, which has no default.
- The node operator has to give your account in its tenant list. The node accepts within a round if the commitment reaches its minimum size.
- After storing or removing objects, run it again with `--replace`. While a commitment stands, `rm` and `prune` cannot delete the objects it covers.
- A node has one commitment per wallet, over the objects of one index. `commit` with another index for the same node and wallet is refused without `--replace`, which puts its list in the place of the first.
- `tenantctl object uncommit --key storage.key --chain $chain --nodes $nodes --wallet wallet.key` ends the commitments from the next window, or withdraws a proposal that is still pending. Run it again after that window to get the deposit back, then `prune`.

## Repair without being there

Nothing repairs itself on a node, and only you can: the index and the keys are yours. `repair --all` checks every object of an index and restores the copies that were lost. Leave it running on a machine that stays on:

```bash
tenantctl object repair --all $base --root root.seed --nodes $nodes --every 1h
# a published bucket: publish the list again after copies moved
tenantctl object repair --all $base --root root.seed --nodes $nodes --every 1h --bucket photos --wallet wallet.key
```

- It runs only where you start it. Without `--every` it makes one pass and ends, with an error if an object is still short of copies, so a scheduler of your own can call it instead.
- `--nodes` are the nodes that may take a new copy. Give more than three: with exactly three, a node that is gone for good has nothing to replace it.
- Each pass asks every holder for one random part of every object, as `audit` does, so a partly damaged copy is found only by chance. An object that needs repair has every copy read in full.
- While a node does not answer, an object that still answers from two accounts is left alone for `--grace` (24h) before it is copied again, so that a restart costs nothing. Below two, or when a node says a copy is gone or damaged, it is repaired at once. The grace starts again when the command does.
- A repair that fails for an object with two copies is tried again after `--grace`, not at the next pass: each attempt reads every copy.
- It deletes nothing: a node that is gone stays listed for the object, so that `rm` still asks it to delete.
- A node that says a copy is gone and then serves it whole costs nothing but the reading: nothing is written or published, the command says which node it was, and the object is not read again before `--grace` is over, unless another node says it lost its copy.
- After three passes in which a node no longer had a copy this command wrote to it, or lied about one in that way, the node is sent nothing more and its copies are no longer counted until the command starts again: another of `--nodes` takes a copy instead.
- With `--every`, a bucket is published again at most every 6 hours. Repairs made since the last publication are recorded in your index meanwhile.
- While it runs, it holds your storage key and secrets root in memory, and the wallet's key if you give `--wallet`. Publishing pays a fee each time copies moved. A bucket with changes you have not published is not published for you. Give it a wallet of its own with a small balance.
- One command looks after one index. The S3 gateway keeps one per bucket (`<buckets>/<bucket>.json`).

## Finding nodes

A provider may publish where its storage node is ([ADR-068 Amendment 3](../docs/adr/068-storage-nodes-and-encrypted-objects.md)). `object nodes` asks mailboxes for those addresses and prints the nodes that take your storage key, as `--nodes` expects them:

```bash
tenantctl object nodes --key storage.key --chain $chain --chain-spec chain-spec.json
# or your own mailboxes
tenantctl object nodes --key storage.key --chain $chain --mailboxes https://mailbox.example --mailbox-ca mailbox-ca.pem
```

- It tells you which nodes exist and admit you, not which to trust or how far apart they are. Choosing them stays yours.
- Every node it asks learns your IP address and your storage public key. It asks each address once, 256 at most, and says when it stops there.
- A mailbox cannot forge a record, but it can withhold one. When mailboxes do not answer or disagree, the command says so: the list may not be every node.
- Only public addresses are contacted.

**A node that moved.** Give `repair` the same `--chain-spec` or `--mailboxes`: a holder that does not answer is looked up by its account, and the index takes the new address once the node there has the account's key and still holds the copy. Nothing is copied. A move by itself does not publish your bucket again; the next publication carries the new address. `repair` and `repair --all` do this.

`--allow-private-addresses` and `--allow-http-mailboxes` are for a test network on one machine.

## Named objects

An Agent that stores a lease's logs under a write grant ([ADR-068 Amendment 2](../docs/adr/068-storage-nodes-and-encrypted-objects.md), proposed) names them `observation/<lease>/...`. They are not in your index; ask the nodes, with your storage key alone:

```bash
tenantctl object names   --key storage.key --chain $chain --nodes $nodes --prefix observation/42/
tenantctl object rm-name --key storage.key --chain $chain --nodes $nodes --name <name> [--name <name>]...
```

- A node serves ten pages of 1,000 names a minute. A listing cannot prove that nothing was left out.
- `rm-name` deletes the bytes on each node given. The node keeps the name, marked `deleted`, so that "written then removed" does not look like "never written". While its grant still holds, the Agent can send the same bytes again, and the name is then `held` again.
- `rm-name` deletes in name order, page by page. When a node's pace stops it, it prints what it deleted and the name it stopped after: run it again a minute later with the names that follow. Names that start alike (one segment's) keep its listings short.
- A node takes these writes only if its operator turned `storage.write_grants` on.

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
- A grant names one key. When the lease's Agent rotates its identity key, its grants stop working: sign a new one.
- **A grant cannot be withdrawn**, and what a reader has downloaded stays with them. A node also checks the lease at each read: once the lease is over, it serves nothing more, whatever `--ttl` said. A node serves at most four times the bytes named, counted again after a restart, until the grant expires or its operator removes your `grant_key_id`.
- The file does not contain the data keys: without them the reader gets ciphertext. Passing them sealed to the reader is the work of the client that deploys the workload, not of this command.
- Keep `storage.key.mldsa` with `storage.key`. It is not encrypted, even when the key is a password-protected keystore. It signs nothing without the storage key. If you lose it, run `grant-key` again and give operators the new id.
- The genesis hash in the grant is read from `--chain`; `--genesis` makes the command refuse any other.

## After you change your key

A storage node that reads the chain follows `tenantctl keys rotate` by itself ([ADR-068 Amendment 5](../docs/adr/068-storage-nodes-and-encrypted-objects.md)): when your storage key is your account's key, use the new key with `--key` once the change is finalized. The operators keep listing your account, and your objects and quota stay. The replaced key makes no more calls; grants it signed are still taken for 28,800 blocks, about one day.

To keep signing grants, copy the ML-DSA half next to the new key, so that the id the operators list still matches:

```sh
cp old.key.mldsa new.key.mldsa
tenantctl object grant-key --key new.key --account <your account>   # prints the same id as before
```

A storage key of its own, made with `keystore new`, is not your account's key and does not change with it. Ask the operator of a node that reads no chain to list your new key.

## Upgrading

The object index is now authenticated as a whole, not only entry by entry. For an index made by an earlier `tenantctl`:

1. **`object rm`, `object prune` and `object repair` now need `--root root.seed`**, because they write the index. Scripts that call them must add it.
2. Run `tenantctl object seal --index index.json --root root.seed` once on each index, the S3 gateway's `<buckets>/<bucket>.json` included. It lists what the index names and asks before authenticating it. Until then every command that takes `--root`, and the gateway, refuses the index.
3. Keep an index under its file name: the tag covers it. To restore a backup, put it back under that name.
4. An older `tenantctl` that writes the index drops the tag, and step 2 is needed again.

## Publish a bucket (ADR-074)

Publishing stores the list of objects of an index on the storage nodes, sealed under your secrets root, and records on chain which list is the current one. The index file can then be rebuilt, and two machines can share a bucket. [Design](../docs/adr/074-replicated-manifest-and-onchain-pointer.md).

```bash
tenantctl object publish   $base --root root.seed --nodes $nodes --bucket photos --wallet wallet.key
tenantctl object status    --index index.json
tenantctl object pull      $base --root root.seed --nodes $nodes --bucket photos --wallet wallet.key   # or --account <hex>
tenantctl object buckets   --root root.seed --key storage.key --chain $chain --nodes $nodes --account <hex>
tenantctl object unpublish $base --root root.seed --wallet wallet.key
```

- **What it changes about erasure.** A published list holds the wrapped keys. Against someone who holds your secrets root, deleting an object is no longer final: a node that ignored the deletion and kept an old list and the old object can serve both. Do not publish a bucket whose deletions must be final.
- **What the chain shows:** your account, how many buckets it has, how often each is published and which providers hold the list. No bucket or object name.
- **The wallet** signs each publication and pays its fee and the bucket's deposit, which `unpublish` gives back. As with every signing command, the first use pins it to the chain's genesis (`<wallet>.genesis`); `--genesis` names it, `--accept-genesis` re-pins. The S3 gateway never holds it: what S3 clients write stays on your machine until you publish.
- **To recover** you need the secrets root, the storage client key, your account, a chain node and the addresses of the storage nodes. Nodes serve a blob only to the key that wrote it. `tenantctl object keygen --root root.seed --out storage.key` derives that key from the root, so that the root's recovery phrase recovers it too; a key created with `keystore new` must be backed up beside the root.
- **Recover through a chain node you run.** An index that is empty has no earlier sequence to compare with, so the chain node you ask decides which publication is the latest. A node that lies can answer with an older one whose list is still on a storage node, and nothing shows it. If the node is not yours, run `pull` against a second, independent one and compare the sequence it prints.
- `publish` is refused when the bucket was published from elsewhere since: `pull` first. `pull` refuses to drop unpublished changes unless you give `--discard`. Nothing is merged.
- `unpublish` forgets the sequence: a bucket published again starts at 1, and an index that had read a later sequence refuses it until it is made new.
- If `publish` ends without seeing its change on chain, run it again.
- In a published bucket, a replaced object stays on the nodes until the next publication, so that the published list stays readable. `rm` deletes at once.
