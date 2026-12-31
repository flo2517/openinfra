# Running a queue node

Status: draft. Steps marked (verify) are not yet followed once, literally, in suite 110. Until they are, this page
is a plan, not a proof.

## Start a node
A queue node is the `queuenode` program (`control-plane/cmd/queuenode`). It is off by default: without `--enable` it
refuses to start. It serves only the queues whose owner bundle it was given, one `--bundle` per queue.

    queuenode --enable --chain-rpc <json-rpc url> --genesis-hex <32-byte hex> --provider-hex <your provider account> \
      --store-dir <dir> --state-dir <another dir> --replay-dir <dir> --bundle <owner's bundle file> \
      [--node-key-file <key> --certificate-file <replica certificate>]    (verify: the key and certificate commands)

- It listens on loopback by default. `--listen-public` is off, and a public listener would need TLS (ADR-084 Amendment 3).
- `--max-queue-bytes` (default 1 GiB) is the most it takes for one queue, and `--max-total-bytes` (default 8 GiB) for all of them.
- Stop it by stopping the process. Its stores stay, and the chain is not touched.

## Take a new bundle
A bundle is read only at start. When the owner changes the readers (`tenantctl queue readers --yes --out <file>`),
the chain moves to the next version, and each provider must restart its node with the new bundle (`--bundle <file>`).

- A removed reader can still read from a node that has not re-checked the chain: for 100 blocks (about 5 minutes at 3 seconds a block)
  after the change is final, and for 300 blocks (about 15 minutes) if that node cannot read the chain.
- A node still on the old bundle stops serving the queue after that delay. A node restarted with the old bundle
  prints that this queue is not served and serves its other queues. If no bundle it was given is admitted, it does not start.
- Every reader and writer of the queue needs the new bundle too.
- A removed reader keeps the private key it read with. For the messages sent from now on, the owner makes a new key
  (`tenantctl queue consumer-key`) and gives it to the readers that stay and to the writers. `consumer-key` writes the
  private key sealed under a passphrase, the same as the wallet: you are prompted for it twice, or on a piped stdin
  it takes two lines. Every command with `--consumer-private-file` asks for the passphrase again, and a key cannot be
  recovered without it: there is no recovery phrase for a consumer key.
- After a list change, each writer's first send at the new version must add `--first-send`. Without it the send is refused
  by name, and nothing is sent. Only that first send needs it; later sends need nothing. A writer whose pin file was lost is
  refused even with `--first-send`: restore the file from a backup.
- Messages sent before a reader was removed, or before it was added, are sealed to the keys of the readers they were sent to.
  A reader opens only its own messages. A reader that meets a message it cannot open skips it with
  `tenantctl queue ack --skip-unopened --sequence N --entry-hash H` (the command and hash are printed by the receive), and
  that message is then a dead letter for that reader only.

## End a queue (the owner)
The chain holds 10 units on the owner's account for each queue, from runtime version 50 on. `tenantctl queue create` says so before it signs.

- `tenantctl queue retire --wallet <file> --chain <url> --queue-id-hex <id>` ends the queue for good. Read what is left in it first.
- `tenantctl queue remove` with the same options then deletes its record, and the 10 units come back. After a key change, the new key's
  wallet signs it and the units come back to the same account. A queue created before that version returns nothing.

## Gather the nodes (the owner)
A queue is stored on five nodes (R = 5, W = 3), run by at least three independent operators (ADR-060 section 4).
The commands do not check who runs a node: the owner does.

- The owner needs a live lease on each of the five providers (ADR-067 Amendment 3). Every send and read names it. When the lease
  on a provider ends, that node refuses sends and reads for this queue.
- The replica file has one entry per node: `provider`, `url`, `lease_id` (the owner's lease on that provider) and
  `certificate`. The owner gives it to every reader and writer, with the bundle.
- An entry is freed only when every reader on the list has acknowledged it. A reader that stops fills the queue, and sends
  are then refused until the owner takes that reader off the list.

Nothing announces a node or places a queue on one, and messages are not billed: those are not built.
