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
   or the chain's logs fill the 80 GB. The provider's Agent needs two more settings in this file
   and an XFS disk under Docker: do that now, before any image is pulled (section 3a, point 1).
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

1. Build the chain from the same tree as the Control Plane. The node and the Control Plane
   must come from one commit.

   **Two source folders, never mixed.** The programs and three tools come from different commits:

   - `/home/openinfra/src-f69b109a`, the image's commit
     (`f69b109a4c3ed6283a5cd1c606a792e9d40bdbba`): the node image, the Control Plane,
     `controlplane-admin`, the Agent and `tenantctl`. The compose files, `make-material.sh`,
     `export-spec.sh` and the governance scripts are used from here too, and `material/` and
     `.env` live here: the compose files build from the folder they are in, so from the other
     folder `--build` would build the programs of `main`.

     ```bash
     git clone https://github.com/flo2517/openinfra /home/openinfra/src-f69b109a
     git -C /home/openinfra/src-f69b109a checkout --detach f69b109a4c3ed6283a5cd1c606a792e9d40bdbba
     ```

   - `/home/openinfra/scripts-main`: only the known-key check
     (`scripts/check-no-known-keys.py`) and the files of `deployments/testnet/vm/`, which the
     image's commit does not have or has in an older version. They come from `9726a3b80f201bfd7a855a43bebbb2b2134cb635`, a
     commit of `main` whose wipe also removes the Agent's folder. The operator writes that hash
     here. Until then, neither the wipe nor the check runs.

     ```bash
     git clone https://github.com/flo2517/openinfra /home/openinfra/scripts-main
     git -C /home/openinfra/scripts-main checkout --detach 9726a3b80f201bfd7a855a43bebbb2b2134cb635
     cd /home/openinfra/scripts-main/deployments/testnet
     test -f scripts/check-no-known-keys.py && grep -q '^main "\$@"$' vm/rehearsal-wipe.sh && echo 'right scripts'
     ```

     It must print `right scripts`.

   Before using either folder, check `git -C <folder> rev-parse HEAD` (the hash above) and
   `git -C <folder> status --porcelain` (empty). The wipe of a rehearsal removes both folders:
   clone them again afterwards.

   **The image already built is the one that runs.** The compose files name it
   `openinfra-node:testnet`, and `--build` would compile the node again for hours, without the
   commit in its version. Check the image, give it that name, take the node's program out of it
   for the next steps, and build only the Control Plane's image, which the faucet uses too:

   ```bash
   cd /home/openinfra/src-f69b109a/deployments/testnet
   docker run --rm --entrypoint openinfra-node openinfra-node:testnet-50 --version   # must show f69b109a4c3
   docker tag openinfra-node:testnet-50 openinfra-node:testnet
   mkdir -p ../../blockchain/target/release
   id=$(docker create openinfra-node:testnet)
   docker cp "$id":/usr/local/bin/openinfra-node ../../blockchain/target/release/openinfra-node
   docker rm "$id"
   docker build -f ../../control-plane/Dockerfile -t openinfra-control-plane:testnet ../..
   ```
2. Read the boot node's peer id from its key (`openinfra-node key inspect-node-key --file
   material/bootnode.key`), then write the chain spec with
   `deployments/testnet/scripts/export-spec.sh` (README step 2). The files of keys hold bare
   hex, without the `0x` that `openinfra-node key generate` prints: the export refuses it. Then
   check that no key everyone knows (the development accounts, the all-zero key) is in them:

   ```bash
   cd /home/openinfra/src-f69b109a/deployments/testnet/material
   python3 /home/openinfra/scripts-main/deployments/testnet/scripts/check-no-known-keys.py chain-spec.json authorities.txt \
     governance-members.txt allocation.txt "$TREASURY"
   ```

   It must end with status 0. Only then record the hash of the spec in the operator's notes and
   publish it. Do not search the spec by hand instead: the runtime's own code holds two of these
   keys as constants, which gives nobody any right, and zeros are ordinary empty fields there.
3. Create `.env` from `.env.example` (mode 0600), fill in the passwords and
   `OPENINFRA_TESTNET_BOOTNODE=/dns4/bootnode/tcp/30333/ws/p2p/<peer id>`, then start the chain:
   `docker compose -f docker-compose.yml up -d --no-build --scale faucet=0 --wait`. Go on only when the boot node
   counts its three peers (`system_health`) and the finalized head moves
   (`chain_getFinalizedHead`, twice, a minute apart).
4. Start the Control Plane layer:
   `docker compose -f docker-compose.yml -f control-plane.yml up -d --no-build --scale faucet=0 --wait`.
   PostgreSQL, Redis and IPFS are on the `data` network only, and the Control Plane is
   the only container that joins it.
5. Check: the two commands of section 1, point 4; `docker network inspect` shows
   `data` as internal; the Control Plane's health probe passes.
6. Fund and register the governance members as the README says, then take the two votes of
   "Commissioning on the real network" below. The vote that verifies the first provider comes
   after section 3a.

## 3a. The first provider's Agent

It runs directly on the VM, not in a container: inside one, `127.0.0.1` would not be the VM's
mailboxes. The files of `deployments/testnet/` do not start it.

1. **Disk quota.** Docker enforces it only with the `overlay2` driver on XFS mounted with
   `pquota`. XFS alone is not enough: the containerd image store, the default of new Docker 29
   installs (`docker info` shows `overlayfs`), accepts the limit and ignores it there too. Follow
   "Disk quota" in `deployments/provider-agent.md`, and keep the log settings of section 1 in the
   same `daemon.json`. What Docker already holds is hidden by the new mount, so do this first.
2. **Network isolation.** Run the watcher as a systemd unit, `/etc/systemd/system/openinfra-network-policy.service`,
   enabled at boot, which runs `openinfra-agent network-policy apply --watch 10` as root. It loads the rules before
   Docker starts, it does not stop when Docker does, and it never gives up:

   ```ini
   [Unit]
   Description=OpenInfra workload network policy
   After=nftables.service
   Before=docker.service
   StartLimitIntervalSec=0

   [Service]
   ExecStartPre=/usr/local/bin/openinfra-agent network-policy apply
   ExecStart=/usr/local/bin/openinfra-agent network-policy apply --watch 10
   Restart=always
   RestartSec=2

   [Install]
   WantedBy=multi-user.target
   ```

   `sudo systemctl daemon-reload`, then `sudo systemctl enable --now openinfra-network-policy.service`. Root runs
   `/usr/local/bin/openinfra-agent`, so that file belongs to root and the Agent's user cannot write to it. The Agent is started only
   after the checks of point 5 pass. If the Agent is a unit too, give it `After=` and `Wants=` on this one. Loading
   the rules once is not enough: a firewall reload can remove them, and containers that already run would then reach
   the VM's own services.
3. **State folder.** On a new chain the Agent starts with no `.openinfra-state`. If one is there
   from another chain, move it aside first. The Agent's folder goes on the data disk, the one
   Docker uses (`/srv/docker`), not on the system disk: the Agent announces the size of the disk
   that holds its folder, and the quota is enforced on the data disk. `/srv/docker` belongs to
   root, and the folder holds the Agent's private keys: create it for the user that runs the
   Agent, closed to everyone else, and run the Agent from there:

   ```bash
   sudo install -d -m 0700 -o openinfra -g openinfra /srv/docker/openinfra-agent
   [ "$(stat -c %d "$(docker info -f '{{.DockerRootDir}}')")" = "$(stat -c %d /srv/docker/openinfra-agent)" ] && echo 'same disk'
   ```

   The second command must print `same disk`. Never put the folder inside Docker's own root
   (`docker info -f '{{.DockerRootDir}}'`, which is `/srv/docker/data` on this VM). If the Agent is a systemd unit, give it
   `RequiresMountsFor=/srv/docker/openinfra-agent`.
4. **Configuration** (`config.yaml`, `chain:`): `mailboxes` lists both local mailboxes, and
   `payment` holds the provider's prices.
5. **Checks**, from the Agent's folder, as the user that runs it. Start the Agent only when all pass:

```bash
fail() { echo "$1" >&2; exit 1; }
grep -Eq '^    min_price_[a-z_]+: [1-9]' config.yaml || fail 'chain.payment is missing, or every price is 0'
[ "$(grep -c '^  - http://127\.0\.0\.1:' config.yaml)" -ge 2 ] || fail 'chain.mailboxes does not list both local mailboxes'
report=$(openinfra-agent doctor) || fail 'doctor did not run'
grep -qx 'Network isolation: OK' <<<"$report" || fail 'network isolation is not in place'
grep -qx 'Disk quota: OK' <<<"$report" || fail 'the disk quota is not enforced'
systemctl is-enabled --quiet openinfra-network-policy.service || fail 'the network policy watcher is not enabled at boot'
systemctl is-active --quiet openinfra-network-policy.service || fail 'the network policy watcher is not running'
```

`doctor` checks the rules at that moment; the two `systemctl` lines check the watcher that keeps them loaded
(it loads them again every 10 seconds; the Agent checks them before it starts a container, not while one runs).
Without a price above zero in `chain.payment`, the `Payment:` line of `doctor` says `NOT CHECKED`, and the
Agent refuses to start on this chain.
The disk quota check matters most here: the Agent ignores the development waiver only when a Control
Plane is not local, and on one VM it is local. Never set the waiver on this network.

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
  `docker image rm openinfra-node:testnet openinfra-control-plane:testnet`. The Agent's folder
  (`/srv/docker/openinfra-agent`) isn't in a volume: stop the Agent, then delete it too, since it
  holds the provider's keys.
- Deleting a file does not erase it from the VM's virtual disk. The keys are gone only once
  the disk itself is destroyed, so none of them is ever used again.
- Removing the VM itself is the operator's decision and is not part of this repository.

## 7. Choices for the operator before the start

1. The go-ahead for the VM and for the first start (separate, explicit).
2. Which services run: the minimum is boot node, three authorities, Control Plane,
   PostgreSQL, Redis. The faucet and IPFS are optional for this level.
3. Metering and the event-log switches: off by default in `.env.example`. Turning one on is
   a separate decision with its own checks. On-chain scheduling is on there, and does nothing
   until governance has turned on the chain's own flag.
4. The dashboard: stays inside the container; read it through the forwarder in the README. Publishing it needs its own authentication design first.
5. The mailbox list is required at level one too: `export-spec.sh` refuses a spec without two
   operator entries. On one VM both mailboxes run under two accounts, both the operator's, so this
   gives no independence; the level-(b) plan covers real operators.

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
4b. **The provider's account must be funded** before its registration, with
   `controlplane-admin fund-account <account-hex> <amount>`, run with a build that does not have the
   `--expect-genesis` flag (every build from the installation image's commit, `f69b109a4c3ed6283a5cd1c606a792e9d40bdbba`),
   which funds without naming the chain. A build that has the flag, from a later commit named in the release
   notes, takes `fund-account <account-hex> <amount> --expect-genesis <0x hex>` and refuses to sign for any other
   chain. Check the build before you run it: `controlplane-admin fund-account 2>&1 | grep -q -- --expect-genesis`
   succeeds only on a build that has the flag, and then pass it. Every binary built from the repository for
   the installation (`controlplane-admin`, the Agent, `tenantctl`) comes from the image's commit, never from the
   current `main`. Check it before using any of them: `git -C <source tree> rev-parse HEAD` must print that hash,
   and `git -C <source tree> status --porcelain` must print nothing. The Agent's account is the public
   half of its `identity.key`. That file is the private seed: never copy or print it.
4c. **A provider is verified by the validators** before its join completes (a governance
   proposal, two thirds of the active validators, then a delay). The governance members must
   be registered as network validators first. Not yet rehearsed.
5. **Turning on on-chain scheduling is a governance act.** The chain flag
   (`OnChainSchedulingEnabled`) can only be changed by governance (`EnsureGovernance`), not
   by sudo. The Control Plane's own flag does nothing without it. Each member votes with
   their own key, on their own machine: see "Commissioning on the real network".
   Do not use `controlplane-admin set-on-chain-scheduling` here: it needs every member's
   private key on one machine.
   Timing on the public runtime: voting lasts 3 hours of blocks, then the proposal waits one
   day (execution delay). Plan one day.
6. **Fees and the new runtime.** Runtime 47 changes the fees (about 210 units free for an
   order). Joining costs about 41 units and each order about 19 (read from the runtime code), so a
   provider needs its bond plus fees for many orders before it earns anything. The real network starts on
   the runtime of its image (50 at `f69b109a`), and these figures were read on 47: read the balance after
   the join and after the first order.

## Commissioning on the real network (what the code says, 30 December)

**One member, one key, one machine.** The members' keys never reach the VM. Each member opens a
tunnel to the chain's RPC (`ssh -L 9944:127.0.0.1:9944 <operator>@<vm>`) and runs, with
`SUBSTRATE_RPC_URL=http://127.0.0.1:9944` and `VALIDATOR_SIGNER_KEY_FILE=<their own key>`:

```bash
networkvalidator governance propose-scheduling on --expect-genesis <0x hex>          # one member
networkvalidator governance propose-verify <provider hex> --expect-genesis <0x hex>  # one member
networkvalidator governance vote <proposal id> approve --expect-genesis <0x hex>     # every member
networkvalidator governance execute <proposal id> --expect-genesis <0x hex>          # one member, a day later
```

`vote` prints what the proposal does before it signs; add `--dry-run` to read it and stop.
Each member compares the provider's account with the one its operator gave them directly.
`--expect-genesis` is the genesis hash (`chain_getBlockHash` with `[0]`) of a node started from
the published spec file, once that file's SHA-256 was checked. Never copy it from the message
of a refused command: that is the hash of the chain being refused.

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
Neither is put in the genesis: the first votes then prove, before anyone depends on them, that
the members can reach two thirds and that a proposal executes.

**Funding the first provider on the real network.** The genesis allocation funds the founding
accounts (the faucet and the bridge are in `allocation.txt`). Add one more there, used only
to fund other accounts, with its key off the VM. The first provider's account is funded from it
with `controlplane-admin fund-account <account-hex> <amount>` on the installation image's build, which has no
`--expect-genesis` flag; on a build that has it (see step 4b), pass `--expect-genesis <0x hex>` as well. Do not use the bridge's or the
faucet's key: a running service signs with it, and the two would take each other's place in
the queue. The first provider gets its bond (1,000 units) plus 1,000 units for fees,
so 2,000 in all: at about 41 units to join and about 19 per order, the fees cover some 50 orders before income.
These two figures are estimates: read the account's balance after the first order.
A provider with no units left can neither close an order nor collect. Do this before the provider's
`register_provider`.

**Rehearsal difference, stated plainly.** The spec export refuses a node built with
`fast-governance` (blockchain/node/src/chain_spec.rs, `refuse_test_clocks`): by design, a
public chain cannot start with a test stack's clocks. So a rehearsal with short windows
cannot use `export-spec.sh`. That refusal stays, with no rehearsal-only exception: the
short-window rehearsal uses a development chain, which differs in more than the window length.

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

**Independence, stated plainly.** At level one all six governance members are the
operator's own keys. A vote of six here proves the mechanism, not that
six independent people agreed. Real commissioning needs members who hold their own keys.

## Half B results and what the installation must do (30 December)

Run on a short-window development chain (fast-governance node, dev genesis with the six
throwaway member keys), one Agent, one Control Plane, PostgreSQL and Redis in containers.
Every step below is one the installation must reproduce or check.

**Done and read back**

- Scheduling flag: proposed, two approvals, executed by the tool, read as true (block 57).
- Provider verification: proposed, two approvals, executed, read as Verified (block 425).
- Agent registered and joined; ACTIVE with heartbeats.
- One order (httpd image pinned by digest): escrow funded, spec delivered and verified,
  container running, deploy confirmed on chain (block 838 for the second order),
  stopped by the tenant (`tenantctl stop`, lease Completed), container stopped by the Agent.
- Balances (plain units, read from `System.Account` at the finalized head):

| | Tenant free | Tenant reserved | Provider free | Provider reserved |
|---|---|---|---|---|
| before the stop (block ~941) | 13899 | 6048 | 18946 | 1010 |
| after the stop (block ~956) | 13905 | 6036 | 18946 | 1010 |

- **Money back is not complete.** The escrow of this lease (2000) is still held: `tenantctl escrow
  refund` says the refund window runs until block 29744 (about one day). The reserved figure fell by
  12 and the free figure rose by 6; I have not yet established where the rest went (the stop's fee and any deposit). The tenant can claim the
  escrow back after that block; a first claim before it is refused. Rerun the refund then and
  record the final balances here.

**Findings the installation must cover (each one stopped the rehearsal once)**

1. **The Agent's state folder is per chain.** A folder kept from another chain gave
   `Invalid transaction: BadProof` on `register_provider`. Before the first start on a new
   chain, move `.openinfra-state` aside (section 3a, point 3), or the join never finishes.
2. **Mailboxes: a tenant's locator is refused when it is not public, an operator's is not.**
   The Agent refuses an on-chain locator that names a loopback or private address (ADR-048
   posture, #300). It exempts the mailboxes in its own configuration (`chain.mailboxes`).
   On one VM the installation sets `chain.mailboxes` to the local mailboxes over `http://` on
   loopback, and never relies on a tenant's locator. The Agent accepts `http://` for any address
   given there, so the operator keeps it to loopback; mailboxes on other machines use `https://`. This is not a weakening: the operator
   chooses the mailbox, the tenant does not. Level (a) cannot pass without this setting.
3. **`chain.payment` is mandatory.** Without it, or with every price at 0, the Agent refuses to start
   on a chain that is not a development one. The installation sets it, and the check in section 3a fails
   when it is missing. The rehearsal used price floors of 0 with `min_funded_secs: 3600`; an operator sets
   real prices.
4. **Network isolation must be loaded before any container starts.** Without it the deploy is
   refused ("network isolation is not in place on the Docker host"). On the VM it is a permanent
   service (section 3a, point 2).
5. **Disk quota.** This host's Docker uses overlayfs, so it cannot enforce a disk quota and every
   deploy is refused. Level (a) needs `overlay2` on XFS with `pquota` (section 3a, point 1). The
   rehearsal used the development waiver `OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV=true`,
   which is for test chains only and must not be on a network that holds money.
6. **Images must be pinned by digest** (`name@sha256:…`); the tenant CLI refuses a tag. An image
   whose default command exits (busybox) ends at once; an image that needs `chown` at start
   (nginx) fails under the Agent's restrictions. The httpd image ran.

**Not yet tested here**: the Compose stack for the same order; a real price list; an order on a
disk that enforces the quota, without the waiver; the final escrow refund after block 29744.
