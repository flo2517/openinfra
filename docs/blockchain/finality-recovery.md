# Recovering a chain that stopped finalizing

Blocks are still produced when GRANDPA stops, but nothing is finalized, so the Agent, the Control Plane,
`tenantctl` and the validator daemon all see a frozen chain. From 64 blocks into the stall (about 3 minutes),
whatever these tools sign from the finalized head arrives expired. The commands below take
`--finality-stalled` to sign from a recent best block instead.

## 1. Diagnose

`chain_getFinalizedHead` stays put while `chain_getHeader` advances. Note the last finalized number `F`.

## 2. Pause the escrows

With the sudo key: `controlplane-admin set-escrow-pause --pause --finality-stalled`. Without one, by governance
proposal, which takes as long as step 5.

## 3. If the voters are only offline

Bring at least two thirds of them back. Finality catches up by itself. Go to step 7.

## 4. If their keys are lost, build the emergency runtime

From the source of the running runtime:

1. Raise `spec_version` by one in `blockchain/runtime/src/lib.rs`.
2. Collect the new voters' Ed25519 public keys, in hex without `0x`.
3. Build:

   ```sh
   cd blockchain
   OPENINFRA_RECOVERY_GRANDPA_KEYS=<key>,<key>,<key> \
   OPENINFRA_RECOVERY_FINALIZED=<F> \
   cargo build --release -p openinfra-runtime --features finality-recovery
   ```

   `OPENINFRA_RECOVERY_AURA_KEYS` (Sr25519, same format) also replaces the block authors.

4. Publish the code hash with the source and the values used. Each validator builds the same file before
   approving it: the build path changes the hash, so build as `deployments/runtime-reference` does.

The upgrade schedules a forced GRANDPA change dated at `F`, applied 10 blocks later.

## 5. Authorize and apply it through governance

Each validator runs its own commands, with its own key in `VALIDATOR_SIGNER_KEY_FILE`:

```sh
networkvalidator propose-upgrade runtime.wasm --finality-stalled        # one validator
networkvalidator approve-upgrade <id> runtime.wasm --finality-stalled   # two thirds of the set
networkvalidator execute-upgrade <id> runtime.wasm --finality-stalled   # after the timelock
networkvalidator apply-upgrade runtime.wasm --finality-stalled
```

A proposal can be named once 8 blocks follow it. With the release windows the vote takes 3 hours, the timelock
24 hours, and execution is open for 24 more: plan on at least 27 hours of unfinalized blocks.

## 6. Start the new voters

Put each new GRANDPA key in its node's keystore (`openinfra-node key insert --key-type gran --scheme ed25519`)
and restart the node. Finality resumes from the forced change and catches up with the head.

## 7. Check, then lift the pause

- The finalized head follows the best block.
- Release the tools built for the new `spec_version`: until then they refuse to sign, as after any upgrade.
  Restart any Agent whose light client does not move.
- A tenant call and a settlement go through.
- Only then: `controlplane-admin set-escrow-pause --resume`.

Calls signed during the stall from the finalized head are lost and must be sent again.

## Limits

- If no block is produced at all, governance cannot run and there is no on-chain recovery: it takes a code
  substitute in the nodes, or a new chain.
- Rehearsed on 23 December 2026 on one node with three validators and the `fast-governance` windows: voters
  replaced, about 260 blocks finalized again. Not yet rehearsed with several nodes, forks or the release
  windows.
