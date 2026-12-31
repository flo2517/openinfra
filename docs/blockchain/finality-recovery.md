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

With the sudo key: `controlplane-admin set-escrow-pause --pause --finality-stalled` (and `--expect-genesis <0x hex>` on
any chain but a dev one). Without one, by governance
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
- An operator that lost its voting key has usually lost its block author key too. Each new author does the same
  with `--scheme sr25519`. Replace the authors in the same upgrade: a lost author leaves its turn empty, and
  the chain is slower until it is replaced.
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
The chain must end with as many finality voters as block authors: governance names the operators again by pairing the two
lists, and with lists of different lengths it cannot, until another runtime upgrade.

The build refuses a `SPEC_VERSION` that is not higher than the one the commit declares, and prints the one it
built on the first line of `openinfra_runtime.hashes`. **Check that it is exactly the running version plus
one:** the build cannot ask the chain and accepts any higher number, which would use up the versions of later
releases.

The file is `out/runtime-recovery/openinfra_runtime.compact.compressed.wasm`, and the command prints its
hashes. The same commit and values give the same hash on any machine; the order of the keys counts.
**Approve only a file you built yourself, with a hash equal to the published one, after each new voter
confirmed its key.** A plain `cargo build` gives another hash, which depends on where the checkout lies.

## 7. Authorize and apply it through governance

If the authors are replaced, **the new author nodes come first**, synced and with their keys: they produce
the blocks from two blocks after the apply, and block production stops without them. A node that runs takes
the key at once, with no restart:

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
change. Call that number `N` and that hash `H`. Until an Agent is moved it takes no new work and cannot claim its
payments, and its workloads run to the end of the lease it last saw, so move it without delay.

Every Agent operator then does the following, in this order.

1. **Run a full node on the Agent's machine.** Use the raw chain spec the network publishes, a fresh base path,
   and no `--sync warp` (full sync is the default). Keep the RPC port on loopback: do not pass `--rpc-external`.

   ```bash
   openinfra-node --chain <network raw chain spec> --base-path /var/lib/openinfra-node \
     --rpc-port 9944 --port 30333 --bootnodes <bootnode addresses the network publishes>
   ```

   Leave it running. It finalizes blocks as the chain goes on.

2. **Check that the node holds the change.** Both checks must pass before the Agent is moved. The results are
   JSON-RPC answers from `http://127.0.0.1:9944/`.

   ```bash
   # the hash of block N on the node: must equal H
   curl -sf -H 'content-type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[N]}' http://127.0.0.1:9944/

   # the finalized head, then its number (hex): must be at least N
   curl -sf -H 'content-type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' http://127.0.0.1:9944/
   curl -sf -H 'content-type: application/json' \
     --data '{"jsonrpc":"2.0","id":1,"method":"chain_getHeader","params":["<finalized head hash>"]}' http://127.0.0.1:9944/
   ```

   If the hash of block `N` differs from `H`, stop. The node is on another fork or is still syncing: do not move
   the Agent to it.

3. **Point the Agent at that node and restart the Agent.** In the Agent's `config.yaml`:

   ```yaml
   chain:
     source: operator_node
     operator_node_endpoint: http://127.0.0.1:9944
   ```

   The endpoint must be a loopback address (`127.0.0.1` or `[::1]`) or a local socket (`unix:///path/to/socket`).
   The Agent refuses any other endpoint when it loads the configuration. Use an Agent release that expects the
   spec version this recovery applies: the source refuses a node that reports another spec version.

4. **Confirm the Agent takes work again.** Confirm it with the first new lease it is offered after the restart. If
   none comes, report it to the network's operators.

   The rehearsal reads the chain with the Agent's own code: in `operator_node` mode the finalized head follows the
   chain after the change, for a reader that ran all along and for a new one. In light-client mode it stays at `F`,
   and once the change is applied it gives no answer at all, also after a restart. The rehearsal does not run a
   whole Agent with a workload.

What the operator trusts. The `operator_node` source trusts its own node about what is final, with no GRANDPA
check in the Agent (ADR-044 §1 allows this for the operator's own node only). The node must be the operator's own.

The bound. The move takes this long: from the moment the voters publish `H`, until each Agent has moved, plus the
full sync time of its node. The rehearsal (`tests/e2e/finality-recovery.sh`, step 9) prints the full sync time of
the operator's node. A real network has no measured value yet.

Limits, to state in the release notes:

- Every Agent operator runs a full node. A light-client-only Agent cannot follow a recovery at all.
- The console follows only once it points at a node the operator trusts.
- The Agent does not check the new voters' block itself (see step 2 and the trust note above).
- Starting a light client from a block after the change without a full node is not built. It needs a trust decision
  first (a design note for it exists).

## 10. Check, then lift the pause

- The finalized head follows the best block.
- Commit the `spec_version` bump as for any upgrade, and release the tools built for it: until then they
  refuse to sign. No later build may carry the `finality-recovery` feature.
- A tenant call and a settlement go through.
- Only then: `controlplane-admin set-escrow-pause --resume` (with `--expect-genesis <0x hex>`, as above).

Calls signed during the stall from the finalized head are lost and must be sent again.

## Rehearsal

`tests/e2e/finality-recovery.sh` runs steps 1 to 10 on a throwaway chain on one machine: four authorities, four
validators, and the voting keys of two of the four destroyed. Both lists are replaced by four new keys each. It
takes about 30 minutes, and needs Docker and a node built with the `fast-governance` windows. Run it again after a
change to this procedure.

It passed on 30 December 2026 at spec 47:

| Time after the loss | What happened |
|---|---|
| 1 min | finality stops at block 21, blocks go on |
| 4 to 15 min | the emergency runtime is built (11 minutes on 4 CPUs) |
| 17 min | the upgrade is applied, about 335 blocks after `F` |
| 18 min | four new voters and four new authors are in the chain state |
| 20 min | every node finalizes again |

Seven nodes then held the same finalized chain: the four authorities, a full node that ran all along, one that joined
during the stall and one that joined afterwards, which synced and finalized in 41 seconds. The block authors
changed with no restart. The nodes without a key also followed after a restart. Signed calls were finalized
again and the escrow pause was lifted.

Not rehearsed: the release governance windows (at least 27 hours of blocks that are not final), several machines,
the console, an Agent with a running workload, a payment settled after the recovery.

## Limits

- If no block is produced at all, governance cannot run and there is no on-chain recovery: it takes a code
  substitute in the nodes, or a new chain.
- Light clients need a way to start from a block after the change before they can be used again. Version 1 is the
  operator-node procedure in section 9; a start from a trusted anchor is not built.
