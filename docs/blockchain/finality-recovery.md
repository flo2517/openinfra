# Recovering a chain that stopped finalizing

**After a recovery that replaces the voters, no light client works on that chain until a new release.** This
covers the Agents already running, any new Agent and the web console. Every Agent operator has to run their own
node (step 9).

Blocks are still produced when GRANDPA stops, but nothing is finalized, so the Agent, the Control Plane,
`tenantctl` and the validator daemon all see a frozen chain. From 64 blocks into the stall (about 3 minutes),
whatever these tools sign from the finalized head arrives expired. The commands below take
`--finality-stalled` to sign from a recent best block instead.

Follow the steps in order. The RPC calls are sent to your own node.

## 1. Diagnose

`chain_getFinalizedHead` stays put while `chain_getHeader` advances. Ask **every** node operator for the
number and hash of their finalized head. `F` is the highest number reported: what one node finalized is
final. `chain_getBlockHash [F]` must give the same hash on every node.

## 2. Pause the escrows

With the sudo key: `controlplane-admin set-escrow-pause --pause --finality-stalled`. Without one, by governance
proposal, which takes as long as step 7.

## 3. If the voters are only offline

Bring at least two thirds of them back. Finality catches up by itself. Go to step 10.

## 4. Decide to replace the voters

Do this **only when more than one third of the voting weight is destroyed**: keys that are gone and can never
sign again. The new runtime cannot stop the old voters from finalizing. While two thirds of them can still
sign, they can finalize one block while the new voters finalize a different one.

- Every operator of a surviving old voter moves the old GRANDPA key out of the node's keystore (the file in
  `<base-path>/chains/<id>/keystore` named `6772616e` followed by the public key) and restarts the node.
  `author_hasKey ["0x<old key>","gran"]` on that node must then answer `false`. Do not use `--no-grandpa`
  instead: such a node currently loses its peers.
- **If the finalized head of any node moves past `F` before step 7 applies the upgrade, stop.** Reject the
  proposal (`networkvalidator reject-proposal <id>`), do not apply, and go back to step 1.
- Treat the old voter keys as compromised from now on. Never reuse one. Nothing on this chain punishes a key
  that signs twice.

## 5. Collect the values

- Each new voter generates an Ed25519 key (`openinfra-node key generate --scheme ed25519`) and sends the
  public key to the others themselves. A mistyped key is a voter nobody holds.
- To also replace the block authors, each new author does the same with `--scheme sr25519`.
- `SPEC_VERSION` is the running `spec_version` (`state_getRuntimeVersion`) plus one. It has to be higher
  than the running one: the chain refuses to apply anything else (`SpecVersionNeedsToIncrease`).
- `FINALIZED` is `F`.
- Both lists hold at most 16 keys, each once. The build refuses anything else.

## 6. Build the emergency runtime

The proposer publishes: the commit of the running runtime, `SPEC_VERSION`, `FINALIZED`, the key lists in
order, and the `blake2b-256` hash of the file they built. **Every voter then builds the file themselves**, from
a clean checkout of that commit, with Docker (BuildKit). The commit must already hold this procedure: a chain
running an older runtime cannot use it as written.

```sh
git checkout <commit>
make runtime-recovery SPEC_VERSION=<n> FINALIZED=<F> GRANDPA_KEYS=<key>,<key>,<key>
```

Add `AURA_KEYS=<key>,<key>,<key>` if the authors are replaced too. Keys are lower-case hex without `0x`.

The build refuses a `SPEC_VERSION` that is not higher than the one the commit declares, and prints the one it
built on the first line of `openinfra_runtime.hashes`. **Check that it is exactly the running version plus
one:** the build cannot ask the chain and accepts any higher number, which would use up the versions of later
releases.

The file is `out/runtime-recovery/openinfra_runtime.compact.compressed.wasm`, and the command prints its
hashes. The same commit and values give the same hash on any machine; the order of the keys counts.
**Approve only a file you built yourself, with a hash equal to the published one, after each new voter
confirmed its key.** A plain `cargo build` gives another hash, which depends on where the checkout lies.

## 7. Authorize and apply it through governance

If the authors are replaced, **start the new author nodes first**, synced and with their keys: they produce
the blocks from two blocks after the apply, and block production stops without them.

```sh
openinfra-node key insert --base-path <dir> --chain <spec> --key-type aura --scheme sr25519
```

The command asks for the secret; do not pass it on the command line.

Each validator then runs its own commands, with its own key in `VALIDATOR_SIGNER_KEY_FILE`:

```sh
networkvalidator propose-upgrade runtime.wasm --finality-stalled        # one validator
networkvalidator approve-upgrade <id> runtime.wasm --finality-stalled   # two thirds of the set
networkvalidator execute-upgrade <id> runtime.wasm --finality-stalled   # after the timelock
networkvalidator apply-upgrade runtime.wasm --finality-stalled
```

`apply-upgrade` cannot be sent with a rotated validator key, because `Keys.act_as` carries no Operational call.
It needs no validator key: run it with any other funded key.

A proposal can be named once 8 blocks follow it. With the release windows the vote takes 3 hours, the timelock
24 hours, and execution is open for 24 more: plan on at least 27 hours of unfinalized blocks.

**Before `apply-upgrade`**, every operator checks that their finalized head is still `F`, and that
`chain_getBlockHash` for a recent block gives the same hash as the others: all nodes are on one fork.

**During the ten blocks after the apply** (about 30 seconds), the scheduled change is in storage:
`state_getStorage` of `0x5f9cc45b7a00c5899361e1c6099678dc2ff65991b1c915dd6cc8d4825eacfcb4`
(`Grandpa.PendingChange`) is not `null`. After that it reads `null` again, also when all went well, and only
the check of the authorities below tells.

**About a minute after `apply-upgrade`**, check that the upgrade replaced the voters:

```sh
# Grandpa.Authorities: a count, then each new key followed by its weight (01 00 00 00 00 00 00 00)
curl -s -H 'content-type: application/json' http://127.0.0.1:9944 --data '{"jsonrpc":"2.0","id":1,
  "method":"state_getStorage","params":["0x5f9cc45b7a00c5899361e1c6099678dc5e0621c4869aa60c02be9adcc98a0d1d"]}'
```

The upgrade schedules a forced GRANDPA change dated at `F`, applied 10 blocks after the block that runs it. If
the old keys are still there, the node log says why (`finality recovery: nothing was replaced`). The new
`spec_version` is then used up: build again from step 5 with a higher one.

Note the number and hash of the block that applied the change (10 blocks after the one that runs the upgrade,
which follows the one with the apply). Step 9 needs it.

## 8. Start the new voters

Put each new GRANDPA key in its node's keystore, then restart the node:

```sh
openinfra-node key insert --base-path <dir> --chain <spec> --key-type gran --scheme ed25519
```

Finality resumes from the forced change and catches up with the head.

## 9. Move the Agents and other light clients

A light client does **not** follow a forced change. The Agent's built-in client and the console stay at `F`
for good, restarts included. Warp sync stops there too: full nodes that kept running follow the change, and a
new or wiped node must use full sync (not `--sync warp`).

At least two new voters publish, each on their own channel, the number and hash of the block that applied the
change. Every Agent operator then:

1. runs their own full node, on the same machine as the Agent;
2. checks that `chain_getBlockHash` on it returns the published hash, and that its finalized head is past it;
3. points the Agent at that node in its configuration, and restarts it:

   ```yaml
   chain:
     source: operator_node
     operator_node_endpoint: http://127.0.0.1:9944
   ```

Until then an Agent takes no new work and cannot claim its payments, and its workloads run to the end of the
lease it last saw, so move it without delay.

The Agent then trusts its own node about what is final instead of checking it itself (ADR-044 §1 allows this
for the operator's own node only). The software has no new starting point for light clients yet.

## 10. Check, then lift the pause

- The finalized head follows the best block.
- Commit the `spec_version` bump as for any upgrade, and release the tools built for it: until then they
  refuse to sign. No later build may carry the `finality-recovery` feature.
- A tenant call and a settlement go through.
- Only then: `controlplane-admin set-escrow-pause --resume`.

Calls signed during the stall from the finalized head are lost and must be sent again.

## Rehearsal

`tests/e2e/finality-recovery.sh` runs steps 1 to 10 on a throwaway chain on one machine (step 9 for full nodes
only): three nodes, three validators, two of the three voter keys destroyed. It takes about 20 minutes, and needs
Docker and a node built with the `fast-governance` windows. Run it again after a change to this procedure.

It passed on 23 December 2026. Finality stopped at block 17 and came back about 300 blocks later, with three new
voters. Six nodes then held the same finalized chain: the three voters, a full node that ran all along, one that
joined 78 blocks into the stall and one that joined after the recovery. The last three also followed after a restart.

An earlier run the same day cut one node off with its own proposal 0 while the others voted. The vote signed on
one fork was refused on the other (`bad signature`), and the upgrade tool refused to approve the other proposal.
That run also replaced the authors. A light client stayed behind, both one that was running and one started
afterwards, and warp sync did not get past the change.

Not rehearsed: the release governance windows (at least 27 hours of blocks that are not final), several machines,
the console, a payment settled after the recovery.

## Limits

- If no block is produced at all, governance cannot run and there is no on-chain recovery: it takes a code
  substitute in the nodes, or a new chain.
- Light clients need a way to start from a block after the change before they can be used again.
