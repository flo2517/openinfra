# Running a chain authority

A chain authority produces blocks and votes on finality. The rules are in
[ADR-085](../adr/085-chain-authority-keys.md). If finality has stopped because too many authorities are gone, go to
[finality-recovery.md](finality-recovery.md) instead.

An authority has three keys:

| Key | Where it lives | What it does |
|---|---|---|
| Block key (Aura) | The node's keystore | Signs blocks |
| Finality key (GRANDPA) | The node's keystore | Votes on finality |
| Operator key | Offline, never on the server | Replaces the other two |

Four rules:

- **A key never runs on two machines.** A spare server gets keys of its own. Two machines voting with one key lose the place.
- **A key never serves two chains**, test networks included.
- **Never start a node from an old copy of its database with the same keys.** The database holds the votes it already
  gave, and without them it can vote twice. Sync from the network, and make new keys.
- Use at least four authorities. With three, finality stops as soon as one is down.

The commands below are those of `networkvalidator`. `SUBSTRATE_RPC_URL` is the RPC address of the node, and
`VALIDATOR_SIGNER_KEY_FILE` the operator's key (or a governance member's, for `governance`). The operator's account needs a
few units for the fees. Every signing command takes `--expect-genesis <0x hex>`, and `--dry-run` shows what it would sign.

## Once: name the operators

A chain starts without operators. Each member first runs `networkvalidator authority show`, which lists the block and
finality keys in the chain's order. One member then proposes the operator accounts in that same order:

```bash
networkvalidator governance propose-adopt-authorities <operator-1> <operator-2> <operator-3> <operator-4> --expect-genesis 0x…
```

The others check the printed list against what each operator gave them, and vote. The command refuses to approve when the
number of the list of voters differs from the one on the member's own node.

## Replace the keys

Do it at once if the server may have been read by someone else, and when you move to a new server.

1. Start the node on the server that will be the authority, with `--validator`, and wait until it is in sync.
2. On that server, make the keys. The node keeps them, and answers this on its private RPC port only:

   ```bash
   networkvalidator authority new-keys <operator-hex>
   ```

3. Where the operator key is, sign with the last line of that output:

   ```bash
   networkvalidator authority replace-keys <keys-hex> --expect-genesis 0x…
   ```

4. **Leave the old keys running** until `networkvalidator authority show` prints the same list number for the chain and for
   the node, higher than before. That takes a few minutes at most while finality works.
5. Then stop the old server, or delete the two old files from the keystore. Their names are `61757261` (block key) or
   `6772616e` (finality key) followed by the public key.

No restart is needed. An operator can do this once an hour. A replaced key can never be used again.

## Add or remove an authority

The new operator makes keys as in step 2 and gives the output to a governance member:

```bash
networkvalidator governance propose-admit-authority <operator-hex> <keys-hex> --expect-genesis 0x…
networkvalidator governance propose-remove-authority <operator-hex> --expect-genesis 0x…
```

A removal is refused when four or fewer remain. To replace an authority of a list of four, admit the new one first.
The removed authority keeps its node running until `authority show` prints the same, higher list number for the chain and
for the node: until then its vote may still be needed.

If an operator key is lost, governance gives the place to a new account, with the same keys:

```bash
networkvalidator governance propose-authority-operator <present-hex> <new-hex> --expect-genesis 0x…
```

## A double vote

A node that sees one key vote for two blocks in one round writes `double finality vote, proof to report: …` to its log.
Anyone can send that proof, from any account:

```bash
networkvalidator authority report-double-vote <proof-hex> --expect-genesis 0x…
```

With five authorities or more, that authority loses its place. With four or less the vote is only recorded, and
governance decides. The usual cause is a spare server that ran with the keys of the first: stop it, make new keys, and ask
governance for the place again.

## After a finality recovery

The recovery runtime replaces both lists, and the chain forgets the operators. Governance names them again, as at the
start.
