# Upgrade rehearsal

Four validators run a private chain on the node of an older runtime. The chain is filled with one record of every
kind, then upgraded version by version the way a network does it: `propose-upgrade`, three votes, the delay,
`execute-upgrade`, `apply-upgrade`, with the operator tool (`networkvalidator`) of the version that is running.
Every version should pass here before it reaches a network.

It needs no Compose stack: Rust, Go, Node 22, `openssl` and Python 3. It is not a suite of `tests/e2e/run.sh` and
does not run in CI.

    ./build.sh node 38:b0de96cb
    ./build.sh runtimes 38:b0de96cb 39:290c93dc 40:ef3ff59d 41:9230ab94 42:2927bdba
    ./build.sh readers 42
    ./run.sh start 38
    ./run.sh upgrade 39 40 41 42    # 2 minutes each; version 42's part then waits 30 minutes for held payments
    ./run.sh readers 42
    ./run.sh fresh <node binary of any of these versions>
    ./run.sh stop

A stopped `start` or `upgrade` goes on where it was when it is run again: `state.json` in the chain's directory
holds the steps done. The builds have the feature `fast-governance` (minutes between a vote and its execution) and
the keys are made on the spot: nothing here is for a real network.

Before the upgrade to 49, each validator restarts on a node of that version: `./run.sh swap <0-3> out/node-49`.

## What the chain holds before the first upgrade

`js/fill.mjs`: nine scheduled leases (running, disputed, with a GPU, ended, never started, two replicas, one whose
provider and tenant both changed their key), two leases of `create_lease`, four escrows with held payments, an escrow
dispute, a round dispute, three bad rounds of one provider, a round nobody closed, a gateway, a queue, a bucket, an epoch,
a private network, availability proofs, and before each upgrade a proposal nobody finishes.

## What is checked

After each upgrade (`js/upgrade.mjs`):

- the code is in block N, the migrations in N+1: which values they add, change or remove, by name;
- every stored value is read with the new version's types and written back the same, byte for byte, and none belongs
  to an unknown item;
- money: the issue equals the sum of the accounts, what is reserved on each account equals what the records say, no
  balance changes in the migration block, and the issue falls by exactly what the events burned;
- no storage version moves again in the next block;
- the four validators finalize the same chain five blocks further.

Then the old records are used under the new version (`js/life.mjs`) and the money is checked again. A lease taken
before the first upgrade is paid and stopped after the last one.

`readers` compares what the Control Plane reads (`control-plane/cmd/chainread`), what the Agent reads through its light
client (`provider-agent/crates/agent-chain/examples/chain_read.rs`) and `chainverify` with the chain. `fresh` syncs a
node from nothing and compares blocks and state around each upgrade.

## Adding a version

1. `./build.sh runtimes 43:<commit>` and `./build.sh readers 43`.
2. In `js/life.mjs`, a `43(api)` entry: use what is new, use an old record of whatever changed, and expire the
   proposal version 42 left open.
3. A new kind of deposit goes into `money` in `js/check.mjs`: a hold nobody checks is an error.
4. If the version changes a call's arguments, add the call to `CHANGED` in `js/upgrade.mjs`: the upgrade is then refused
   while a governance proposal carries it.

`FROM=38 ./run.sh upgrade 42` skips the versions in between, and their entries in `js/life.mjs`.

## In the logs

- "Post dispatch weight is greater than pre dispatch weight", when a new code is applied: the SDK's call asks for the
  whole block. It changes nothing.
- A node pauses about ten seconds while it compiles a new code, also while it syncs. Reads of old blocks are slow for the
  same reason.
- An Agent does nothing at a version it was not built for, so `readers` passes only at the version it was built at.
