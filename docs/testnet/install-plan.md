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

- The chain spec must carry its own genesis identity. A spec exported from a build
  without that change would reuse another chain's genesis hash. Do not start the chain
  before that change is on main and the node is built from it.
- Do not reuse anything from the dev stack: no `deployments/local/` keys, certificates,
  seeds or `.openinfra-state`. Every key below is generated on the VM for this network.
- Size: 2 CPU, 4 GB RAM, 80 GB disk under `/home`. Measured so far (idle, Docker 29,
  this container): PostgreSQL 35 MiB, Redis 5 MiB, IPFS 19 MiB. Not yet measured: the
  chain nodes (four processes) and the Control Plane. Measure both under light load before
  the start, and drop the optional parts (IPFS, a second authority) if the total leaves
  less than about 1 GB free.

## 1. VM setup

1. Create the VM and install Ubuntu LTS with Docker Engine only. No k3s and no other
   workload on it: a provider Agent runs as root on its machine, so whatever else sits
   on the VM is exposed to anything the network runs.
2. Create a system user `openinfra`. Add it to the `docker` group only if it is the one
   that runs Compose. Note: the `docker` group is root-equivalent. Use it for this
   network's operator only.
3. Log rotation for containers: in `/etc/docker/daemon.json` set
   `{"log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}`,
   or the chain's logs fill the 80 GB.
4. Firewall (ufw or nftables): default deny inbound; allow SSH (key login only, no
   password) from the operator's address only. Docker publishes ports through its own
   rules and bypasses the host firewall, so the check is `ss -ltnp` after each start:
   every listener must be on `127.0.0.1`, except SSH.
5. Access: the operator reaches the dashboard, the chain RPC, the faucet and the
   Control Plane's gRPC through an SSH tunnel (`ssh -L 8090:127.0.0.1:8090 ...`). Nothing
   is opened to the Internet at this level.

## 2. Keys and secrets

Each row: who creates it, where it lives on the VM, who owns it and its mode. Mode 0400
for private keys; the owner is the UID the container runs as (65532 for the Control
Plane and the faucet, the chain nodes' UID from the base file: 10001).

| Secret | Created by | Path on the VM | Owner / mode | Notes |
|---|---|---|---|---|
| Boot node key | `openssl` on the VM | `deployments/testnet/material/bootnode.key` | 10001 / 0400 | Fixes the boot node's peer id. |
| Authority node keys (3) | same | `material/authority-N/node.key` | 10001 / 0400 | One per authority. |
| Authority session keys (aura, grandpa) | `openinfra-node key insert` | `material/authority-N/keystore/` | 10001 / 0400 | Inserted from the authority's own seed; the seed is not kept in the repo. |
| Governance members (6 accounts) | operator | listed in `material/governance-members.txt` | account list only, not secret | Each member's key must be backed up. On one VM all six are the same operator: state that in the release notes of this network. |
| Faucet signer | `openssl genpkey` (step 0 of the README) | `material/faucet/signer.pem` | 65532 / 0400 | Holds the faucet reserve. |
| Treasury account | operator | public key only, in `material/allocation.txt` | public | Receives protocol fees. |
| Control Plane bridge signer | `openssl genpkey` | `material/control-plane/bridge-key.pem` | 65532 / 0400 | Funded in the allocation file. |
| Control Plane CA key | a CA of this network only | `material/control-plane/tls/ca.key` | 65532 / 0400 | Signs the Agents' certificates. The dev script `deployments/scripts/generate-dev-certs.sh` must not be used here: it makes dev keys. **Open point**: no generator for a testnet CA exists yet. |
| Control Plane server, client certificates | the same CA | `material/control-plane/tls/` | 65532 / 0400 | |
| PostgreSQL and Redis passwords | `openssl rand -hex 32` | `deployments/testnet/.env` | operator / 0600 | Never in the compose file, never in a log. |

Rules:

- No key is copied from another network, the dev stack, or a CI job.
- `material/` and `.env` are git-ignored. Check with `git status --ignored` before any
  commit that touches this directory.
- Keys are generated once. Rotating a key is a governance matter on the chain
  (see the key-in-force rules in `docs/adr`); on this level, a rotation means a new network (see step 6).

## 3. Build and start

1. Build the chain from the same tree as the Control Plane (`cargo run -p openinfra-node
   -- export-chain-spec --chain public-testnet --raw`, README step 2). The node and the
   Control Plane must come from one commit.
2. Write the chain spec to `material/chain-spec.json` and record its hash in the
   operator's notes.
3. Start the boot node, read its peer id from its log, put
   `OPENINFRA_TESTNET_BOOTNODE=/dns4/bootnode/tcp/30333/p2p/<peer id>` in `.env`, then start
   the rest of the chain: `docker compose -f docker-compose.yml up -d --build --wait`.
4. Create `.env` from `.env.example`, fill it, and start the Control Plane layer:
   `docker compose -f docker-compose.yml -f control-plane.yml up -d --build --wait`.
   PostgreSQL, Redis and IPFS are on the `data` network only, and the Control Plane is
   the only container that joins it.
5. Check: `ss -ltnp` shows only `127.0.0.1` listeners; `docker network inspect` shows
   `data` as internal; the Control Plane's health probe passes.
6. Fund and register the governance members as the README says.

## 4. Backup

- Keys (`material/`, `.env`): an encrypted copy on a second device the operator controls,
  made once after step 2 and again after any change. Never in the repository, never in
  a project file.
- PostgreSQL: a nightly dump from inside the container, encrypted, kept off the VM:
  `docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" | gzip`.
  Test one restore into a scratch container before relying on it.
- Chain data: the three authorities' volumes are the chain. With all of them on one VM,
  losing the VM means a new network, not a restore. State this to the operator; it is
  acceptable for a test network.
- IPFS and Redis: not backed up (rebuilt or unused).

## 5. Update

- Code: check out the new commit, rebuild the affected services only, restart them one
  at a time, and check health after each: `docker compose ... up -d --build <service>`.
- Chain runtime: a governed upgrade on the chain. It is not a restart. A new node binary
  without a runtime change is a restart of one authority at a time.
- Genesis or keys: never changed on a running chain. A new genesis means a new network:
  stop, back up what must be kept, remove the chain volumes, generate new keys and a new
  spec, and start again.

## 6. Stop and remove

- Pause: `docker compose -f docker-compose.yml -f control-plane.yml stop`. Volumes stay.
- Remove the containers, keep the data: `... down`.
- Remove everything of this network: `... down -v`, then delete `material/` and `.env`
  with `shred -u` (and the encrypted backups only when the operator says so), then
  `docker image rm openinfra-node:testnet openinfra-control-plane:testnet`.
- Removing the VM itself is the operator's decision and is not part of this repository.

## 7. Choices for the operator before the start

1. The go-ahead for the VM and for the first start (separate, explicit).
2. Which services run: the minimum is boot node, three authorities, Control Plane,
   PostgreSQL, Redis. The faucet and IPFS are optional for this level.
3. On-chain scheduling, metering and the event-log switches: off by default in
   `.env.example`. Turning one on is a separate decision with its own checks.
4. The dashboard: stays inside the container, read through `docker compose exec` or the
   tunnel. Publishing it needs its own authentication design first.
5. Whether the test should include the mailbox list with two operators. On one VM it
   cannot be real; the level-(b) plan covers it.

## Open points (not blocking level one)

- PostgreSQL connection is not encrypted, even on the internal network. Acceptable while
  only the Control Plane is on that network.
- A testnet CA generator is missing; until it exists, the Control Plane certificates
  cannot be created without a manual procedure.
- The dashboard has no login; it is safe only because it stays on loopback.
- Public boot node, peer port, gRPC port and faucet page exposure: level two.
