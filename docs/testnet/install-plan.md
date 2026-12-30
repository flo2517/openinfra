# Test network: installation plan (first level, one VM)

Status: plan only. Nothing here is run by the repository. The VM is created and the
network started only after the project owner's separate go-ahead.

Scope of this level: one VM, used by one operator, with no outside participants. Opening
the network to other operators, validators or providers is a later level with its own
plan and its own review. Everything below is written so that level can build on it.

Files involved: `deployments/testnet/docker-compose.yml` (chain: boot node, three
authorities, faucet), `deployments/testnet/control-plane.yml` (Control Plane, PostgreSQL,
Redis, IPFS), `deployments/testnet/.env.example`, `deployments/testnet/README.md`.

## 0. Before the first start

- The chain spec must carry its own genesis identity: `deployments/testnet/mark-new-chain.py`
  puts a random value in the exported spec (README step 2). Without it, a second network made
  from the same files would have the same genesis hash as the first. It cannot be added to a
  running chain, so do not start before that script is on main and the spec went through it.
- Do not reuse anything from the dev stack: no `deployments/local/` keys, certificates,
  seeds or `.openinfra-state`. Every key below is made for this network only. The keys the
  services use are generated on the VM; the governance and treasury keys are generated on the
  operator's own device and never copied to the VM.
- Size: 2 CPU, 4 GB RAM, 80 GB disk under `/home`. Measured at rest (one process or
  container each, release builds, Docker 29, a cloud container):

  | Process | Memory at rest |
  |---|---|
  | Chain node (one measured; the chain has four: boot node and three authorities) | 167 MB each, about 670 MB for four |
  | Control Plane (no Agent connected) | 25 MB |
  | Provider Agent (off, not joined) | 26 MB |
  | PostgreSQL | 35 MB |
  | Redis | 5 MB |
  | IPFS (only with `--profile ipfs`) | 19 MB |

  Total at rest about 0.8 GB, plus Docker itself and the faucet: far below 4 GB.
  **Not measured**: the same stack under load (an order placed, blocks under a steady
  transaction load, PostgreSQL growth). Measure that before the first start. Leave out the
  optional parts (IPFS, the faucet) only if the loaded total leaves less than about 1 GB
  free. Do not stop an authority to save memory: finality needs more than two thirds of
  them, so with three, all three must run.
  The risk is the builds, not the running stack: the chain's Rust build and the Control
  Plane's Go build need several GB of RAM and tens of minutes on 2 CPU. Build the images on
  another machine and load them on the VM, or `docker compose up --build` may run out of
  memory on it.

## 1. VM setup

1. Create the VM and install Ubuntu LTS with Docker Engine only. No k3s and no other
   workload on it: a provider Agent runs as root on its machine, so whatever else sits
   on the VM is exposed to anything the network runs. The VM shares no folder with the
   machine that hosts it, holds no credential of that machine or of anything else on it, and
   cannot open connections to its management addresses. No provider Agent is part of these
   files yet: adding one is a separate step.
2. Create a system user `openinfra`. Add it to the `docker` group only if it is the one
   that runs Compose. Note: the `docker` group is root-equivalent. Use it for this
   network's operator only.
3. Log rotation for containers: in `/etc/docker/daemon.json` set
   `{"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}`,
   or the chain's logs fill the 80 GB.
4. Firewall (ufw or nftables): default deny inbound; allow SSH (key login only, no
   password) from the operator's address only. Docker publishes ports through its own
   rules and bypasses the host firewall, so the check after each start is `ss -ltnup` and
   `docker ps --format '{{.Names}} {{.Ports}}'`: every listener must be on a loopback address,
   except SSH (and the VM's own DHCP client), and every published port must start with `127.0.0.1:`.
5. Access: the operator reaches the chain RPC, the faucet and the Control Plane's gRPC
   through an SSH tunnel (`ssh -L 8090:127.0.0.1:8090 ...`), and the dashboard through the
   forwarder on the VM described in the README ("Control plane and data tier"), stopped after
   use. Nothing is opened to the Internet at this level.

## 2. Keys and secrets

Create the material of this network with `deployments/testnet/scripts/make-material.sh`
(it refuses a non-empty directory and never reads `deployments/local/`). It makes the
network's CA, the Control Plane and Agent certificates, the bridge and faucet signing
keys, and the node keys, then prints the commands that give each file its owner. The authorities' session keys (aura, grandpa) and the
governance and treasury keys are made as the rows below say.

`material/` itself is 0700 and owned by the operator's account. Each row: who creates it,
where it lives on the VM, who owns it and its mode. Mode 0400
for private keys; the owner is the UID the container runs as (65532 for the Control
Plane and the faucet, the chain nodes' UID from the base file: 10001).

| Secret | Created by | Path on the VM | Owner / mode | Notes |
|---|---|---|---|---|
| Boot node key | `make-material.sh` | `deployments/testnet/material/bootnode.key` | 10001 / 0400 | Fixes the boot node's peer id. |
| Authority node keys (3) | same | `material/authority-N/node.key` | 10001 / 0400 | One per authority. |
| Authority session keys (aura, grandpa) | `openinfra-node key insert` | `material/authority-N/keystore/` | 10001 / 0400 | Inserted from the authority's own seed. Give `--suri` the path of a file or leave it out to be asked, never the seed itself: it would stay in the shell's history. Remove the seed from the VM afterwards. |
| Governance members (6 accounts) | operator, off the VM | public keys only, in `material/governance-members.txt` | public | The private keys can change the chain's rules: they never reach the VM, and each has a backup. On one VM all six are the same operator: state that in the release notes of this network. |
| Faucet signer | `make-material.sh` | `material/faucet/signer.pem` | 65532 / 0400 | Holds the faucet reserve. |
| Treasury account | operator, off the VM | public key only, in `material/allocation.txt` | public | Receives protocol fees. |
| Control Plane bridge signer | `make-material.sh` | `material/control-plane/bridge-key.pem` and `.pem.mldsa` | 65532 / 0400 | Funded in the allocation file. The second file is the ML-DSA half of the event log's key. |
| Control Plane CA key | a CA of this network only | `material/control-plane/tls/ca.key` | 65532 / 0400 | Signs the Agents' certificates. Made by `deployments/testnet/scripts/make-material.sh`, never by the dev script `deployments/scripts/generate-dev-certs.sh`, which makes dev keys. |
| Control Plane server, client certificates | the same CA | `material/control-plane/tls/` | 65532 / 0400 | |
| PostgreSQL and Redis passwords | `openssl rand -hex 32` | `deployments/testnet/.env` | operator / 0600 | Never in the compose file, never in a log. |

Rules:

- No key is copied from another network, the dev stack, or a CI job.
- `material/` and `.env` are git-ignored. Check with `git status --ignored` before any
  commit that touches this directory.
- Keys are generated once. On this level, the answer to a key that may have leaked is a new
  network with new keys (section 6, then section 3), not a rotation on the running chain.
- Before the network opens to anyone else, it is made again from the start: new genesis and
  new keys, none kept from this level.

## 3. Build and start

1. Build the chain from the same tree as the Control Plane (`cargo run -p openinfra-node
   -- export-chain-spec --chain public-testnet --raw`, with the variables and through
   `mark-new-chain.py` as README step 2 says). The node and the Control Plane must come from
   one commit.
2. Write the chain spec to `material/chain-spec.json` and record its hash in the
   operator's notes.
3. Create `.env` from `.env.example` (mode 0600) and fill in the passwords. Start the boot
   node alone (`docker compose -f docker-compose.yml up -d --build bootnode`), read its peer id
   from its log, put `OPENINFRA_TESTNET_BOOTNODE=/dns4/bootnode/tcp/30333/p2p/<peer id>` in
   `.env`, then start the rest of the chain:
   `docker compose -f docker-compose.yml up -d --build --wait`.
4. Start the Control Plane layer:
   `docker compose -f docker-compose.yml -f control-plane.yml up -d --build --wait`.
   PostgreSQL, Redis and IPFS are on the `data` network only, and the Control Plane is
   the only container that joins it.
5. Check: the two commands of section 1, point 4; `docker network inspect` shows
   `data` as internal; the Control Plane's health probe passes.
6. Fund and register the governance members as the README says.

## 4. Backup

- Keys (`material/`, `.env`): an encrypted copy (for example `age`, with a passphrase) on a second device the operator controls,
  made once after step 2 and again after any change. Never in the repository, never in
  a project file.
- PostgreSQL: a nightly dump from inside the container, encrypted, kept off the VM. The VM
  holds only the public half of the backup key:
  `docker compose -f docker-compose.yml -f control-plane.yml exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip | age -r <backup public key> > dump.gz.age`.
  Test one restore into a scratch container before relying on it.
- Chain data: the three authorities' volumes are the chain. With all of them on one VM,
  losing the VM means a new network, not a restore. State this to the operator; it is
  acceptable for a test network.
- IPFS and Redis: not backed up (rebuilt or unused).

## 5. Update

- Code: check out the new commit, rebuild the affected services only, restart them one
  at a time, and check health after each: `docker compose ... up -d --build <service>`.
- Chain runtime: a governed upgrade on the chain. It is not a restart. A new node binary
  without a runtime change is a restart of one authority at a time. Finality waits while one
  of the three is down and resumes when it is back.
- Genesis or keys: never changed on a running chain. A new genesis means a new network:
  stop, back up what must be kept, remove the chain volumes, generate new keys and a new
  spec, and start again.

## 6. Stop and remove

- Pause: `docker compose -f docker-compose.yml -f control-plane.yml stop`. Volumes stay.
- Remove the containers, keep the data: `... down`.
- Remove everything of this network: `... down -v`, then delete `material/` and `.env`
  (and the encrypted backups only when the operator says so), then
  `docker image rm openinfra-node:testnet openinfra-control-plane:testnet`.
- Deleting a file does not erase it from the VM's virtual disk. The keys are gone only once
  the disk itself is destroyed, so none of them is ever used again.
- Removing the VM itself is the operator's decision and is not part of this repository.

## 7. Choices for the operator before the start

1. The go-ahead for the VM and for the first start (separate, explicit).
2. Which services run: the minimum is boot node, three authorities, Control Plane,
   PostgreSQL, Redis. The faucet and IPFS are optional for this level.
3. On-chain scheduling, metering and the event-log switches: off by default in
   `.env.example`. Turning one on is a separate decision with its own checks.
4. The dashboard: stays inside the container; read it through the forwarder in the README. Publishing it needs its own authentication design first.
5. Whether the test should include the mailbox list with two operators. On one VM it
   cannot be real; the level-(b) plan covers it.

## Open points (not blocking level one)

- PostgreSQL connection is not encrypted, even on the internal network. Acceptable while
  only the Control Plane is on that network.
- The dashboard has no login; it is safe only because it stays on loopback.
- Public boot node, peer port, gRPC port and faucet page exposure: level two.

## Rehearsal findings (26 and 30 December, not yet closed)

Run once in a cloud container with native processes (chain nodes, Control Plane, Agent)
and the data services in Docker. Findings, in the order a new operator meets them:

1. **Keystores before the list.** The authorities' session keys (aura, grandpa) come out of
   the keystore step, and `authorities.txt` needs their public keys. Make the keystores
   first, then write the list.
2. **Governance members are Ed25519 PEM keys** (as the validator keys of the dev stack),
   not sr25519 accounts. Keep each PEM off the VM and back it up.
3. **The mailbox list is required.** `deployments/testnet/scripts/export-spec.sh` refuses
   to write a spec without `mailboxes.json` (two or more entries, two operators, two hosts)
   and without `BOOTNODES`.
4. **Boot nodes must be WebSocket addresses.** The Agent's light client dials WebSocket only.
   The boot node must listen on it (`--listen-addr=/ip4/<host>/tcp/<port>/ws`) and the spec's
   `bootNodes` must hold `/ip4/<host>/tcp/<port>/ws/p2p/<peer id>`. Without this the light
   client starts but never gets a finalized head. Found and fixed in the rehearsal.
   `export-spec.sh` refuses a list that is not WebSocket.
4b. **The provider's account must be funded** before its registration: the bridge account
   can transfer funds with `controlplane-admin fund-account <account-hex> <amount>`. The
   Agent's account is the Ed25519 key of its `identity.key` (32-byte seed).
4c. **A provider is verified by the validators** before its join completes (a governance
   proposal, two thirds of the active validators, then a delay). The governance members must
   be registered as network validators first. Not yet rehearsed.
5. **Turning on on-chain scheduling is a governance act.** The chain flag
   (`OnChainSchedulingEnabled`) can only be changed by governance (`EnsureGovernance`), not
   by sudo. The Control Plane's own flag does nothing without it. Commissioning command:
   `controlplane-admin set-on-chain-scheduling --enable --i-know-this-is-not-dev`, with
   `--validator-key <pem>` for each governance member, and `SUBSTRATE_RPC_URL` set.
   Timing on the public runtime: voting lasts 3 hours of blocks, then the proposal waits one
   day (execution delay). The command waits at most 10 minutes by default, so it stops after
   the vote; the execution is a later call once the timelock has passed. Plan one day.
6. **Fees and the new runtime.** Runtime 47 changes the fees (about 210 units free for an
   order) and gives a new key 250 units. The real network must start on runtime 47.

## Commissioning on the real network (what the code says, 30 December)

**Votes at the same time.** A validator may have up to four live proposals
(`GovernanceMaxActiveProposalsPerValidator = 4`, runtime lib.rs). So the two proposals,
`set_on_chain_scheduling(true)` and `verify_provider(first provider)`, can be opened and
voted together. Each waits its own three hours of voting and the one-day delay, both in
parallel. Commissioning therefore takes about one day plus three hours, not two of each.

**What the genesis can already do, and what it cannot.**
- Governance members: admitted at genesis (`Members`, from `governance-members.txt`). They
  still register as network validators (`register_validator`, a funded account): not in genesis.
- On-chain scheduling flag: no genesis setting. It starts off and changes only by governance.
- First verified provider: no genesis setting. `Registered -> Verified` is a governance
  `set_status`.
Putting any of the last two in genesis is a code change to a pallet's genesis config. It would
bypass the vote for that first record only. **Not implemented here: a proposal for security
to decide.**

**Funding the first provider on the real network.** The genesis allocation funds the founding
accounts (the faucet and the bridge are in `allocation.txt`). The first provider's account is
funded from one of them with `controlplane-admin fund-account <account-hex> <amount>`, signed
by that account's key. Fund enough for the bond (`MinStake`) and the fees (about 250 units
for a new key under runtime 47). Do this before the provider's `register_provider`.

**Rehearsal difference, stated plainly.** The spec export refuses a node built with
`fast-governance` (blockchain/node/src/chain_spec.rs, `refuse_test_clocks`): by design, a
public chain cannot start with a test stack's clocks. So a rehearsal with short windows
cannot use `export-spec.sh` as it stands. It needs either a separate rehearsal-only export (a
code change for security) or a development chain, which differs in more than the window
length.

## Two rehearsal chains: what differs (30 December)

The rehearsal has two halves. Half A runs the real spec (public export, runtime 47,
production node). Half B runs a short-window development chain (fast-governance node). A
setting that differs between the two is listed here, so no result of one half is taken for
the other without saying so.

| Setting | Half A: public spec | Half B: short-window dev chain |
|---|---|---|
| Chain name (`system_chain`) | OpenInfra Public Testnet | a dev name (OpenInfra Development or Local Testnet) |
| Node binary | production build, no test clocks | `--features fast-governance` build (test clocks) |
| Voting period | 3 h of blocks (`GOVERNANCE_VOTING_PERIOD_BLOCKS`) | 30 blocks (`fast-governance`) |
| Execution delay | 1 day (`GOVERNANCE_EXECUTION_DELAY_BLOCKS`) | 5 blocks |
| Spec export | `export-spec.sh`, with the mailbox list, boot nodes (WebSocket) and a new chain nonce | not exported: built from the dev genesis |
| Governance members | six keys in genesis `Members` (`governance-members.txt`) | the same six keys, or the dev members (to be stated when run) |
| Proposing and voting | `networkvalidator governance` only, one member's key each | `controlplane-admin` (dev names accepted) or the same `networkvalidator governance` |
| On-chain scheduling flag | off at genesis, changed only by a governance vote | the same rule; the dev tool may flip it |
| First provider verified | a governance `set_status` vote | the same rule |
| Fees and runtime | runtime 47 (about 210 units free per order) | runtime 47 |

Commissioning time on the public spec: the two proposals run at the same time (a validator
may hold four open proposals), so about one day plus three hours. The short-window chain
shows the same order of steps in a few minutes; it does not show the real durations.

**Independence, stated plainly.** In this level-one rehearsal all six governance members are
Florian's own keys, on his own machines. A vote of six here proves the mechanism, not that
six independent people agreed. Real commissioning needs members who hold their own keys.
