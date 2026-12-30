# OpenInfra Network

OpenInfra Network is an MVP of a decentralized provider cloud. Independent providers offer CPU, RAM, storage and network capacity. Workloads are matched to providers and run as Docker containers. A Substrate blockchain records provider identity and stake, leases, availability, reputation, escrowed payments and Reward Points.

> **Status: development software, not production.** The development stack runs on one machine. There is no public network and no paying customer yet. The chain uses development keys and a `sudo` account, and must never be exposed or reused in production. The long-term goal ([ADR-043](docs/adr/043-control-plane-optional-end-state.md)) is a network where the Control Plane becomes optional. Version-by-version progress is in [`ROADMAP.md`](ROADMAP.md), and the work towards the goal is tracked in [issue #255](https://github.com/flo2517/openinfra/issues/255).

### What works today

State on `main`, from [`ROADMAP.md`](ROADMAP.md) and the code. "Off by default" means an operator must turn it on.

| Service | State |
|---|---|
| Containers (Docker, with quotas and isolation) | Works on the development stack. |
| Private networks between a tenant's workloads (mesh) | On main, off by default. Proven in suite 99. |
| Image sharing (images pinned by digest) | Works. Image layers are on when a layer source is set. Signature enforcement is off. |
| Object storage | On main. The full version is in v5.0 (#58). |
| Queues | On main. Suite 110 passes end to end. There is no on/off switch: a queue node runs only when it is started. |
| Managed databases | On main, off by default. The Agent turns it on with `OPENINFRA_AGENT_MANAGED_DATABASES=1`. |
| Virtual machines | On main, off by default. Needs a KVM host. |
| Serverless functions | On main, off by default. Needs a security review before use. |
| Own domains and public ingress (gateway) | Gateway on main, off by default. A customer's own domain is proven end to end (suite 109). The public listener is not open yet (#1681). Names the network provides come in a later version (#55). |
| Logs and metrics | On main, off by default. Logs need `OPENINFRA_TENANT_LOGS_ENABLED`. Metrics need `OPENINFRA_TENANT_METRICS_ENABLED` as well. |
| Console | Stage C0 on main: a read-only page that reads finalized chain heads in the browser. It signs nothing and holds no key. Offer and provider views are not built yet. |
| Snapshot restore on another provider | Planned for v4.1. |

## How it works

```text
                     gRPC + mTLS (protocol/proto)
 Tenant ──► Control Plane (Go) ─────────────────────► Provider Agent (Rust) ──► Docker
               │                                         │
               ├─► PostgreSQL  (authoritative off-chain)  ├─► local Ed25519 identity + sled state
               ├─► Redis       (heartbeats, cache)        │
               └─► blockchainbridge ── JSON-RPC ──┐       └─► (opt-in) embedded light client
                                                  ▼                        │  p2p, finalized reads
                                     OpenInfra chain (Substrate) ◄─────────┘
```

1. **Join.** The Agent creates or loads its Ed25519 identity and joins the Control Plane through a signed `BeginJoin`/`CompleteJoin` exchange. It then sends a signed heartbeat every 15 s.
2. **Schedule.** A tenant submits a workload. The Control Plane ranks providers, creates a lease on chain, and pushes a `DeployRequest` to the chosen Agent.
3. **Run.** The Agent runs the container through Docker. A workload is reported `RUNNING` only once its lease is `Active` at a **finalized** block and the Agent has confirmed the container is up.
4. **Account.** Availability evidence from Network Validators feeds reputation, and escrowed payments and Reward Points settle on chain.

**Agent chain access** ([ADR-044](docs/adr/044-agent-chain-access-and-pull-dispatch.md)) is set through `chain_mode`, which is `pull` by default for `agent-cli init`, the container image and `make dev-up`. **A provider is paid from an escrow only in `verify` or `pull` mode,** where its Agent submits its own signed usage statements, releases held charges and closes escrows; no relay or Control Plane process does it for it. In `off` it is not paid, and the Agent, `agent-cli join` and `agent-cli doctor` say so. `agent-cli init --chain-spec <path>` and the container's `OPENINFRA_AGENT_CHAIN_SPEC_PATH` write the `pull` config; without a chain spec file `init` and the image refuse, and `--chain-mode off` (`OPENINFRA_AGENT_CHAIN_MODE=off`) is the explicit, unpaid rollback.
- In `verify` mode, the Agent checks every pushed deploy against finalized chain state with an embedded smoldot light client, and signs its own deploy confirmation.
- In `pull` mode, it also discovers its leases from the chain, and abandons leases that never receive a spec.

See [`deployments/provider-agent.md`](deployments/provider-agent.md).

## The blockchain

The chain lives in [`blockchain/`](blockchain/): a Cargo workspace containing the node, the runtime and the OpenInfra pallets.

| | |
|---|---|
| Runtime | `openinfra-runtime`, `spec_version` 46, `transaction_version` 29 ([`runtime/src/lib.rs`](blockchain/runtime/src/lib.rs)) |
| SDK | `polkadot-sdk` 2606.0.0, solochain (not a parachain) |
| Block production | Aura (sr25519), 3 s slots |
| Finality | GRANDPA (ed25519), justification period 512 |
| Governance | `pallet-sudo` on the development chain, held by its own emergency key, not the Control Plane's bridge account (**development only**; the node refuses a bridge key equal to it, ADR-049 §7). The public testnet spec has no sudo key. Governance by validator quorum is `pallet-governance` (index 21). Its origins are live for the calls ADR-049 moved to it (stages A to D, part 1). |
| Fees | charged on every signed call: a fixed part plus weight and length ([ADR-046](docs/adr/046-transaction-fees-and-anti-spam.md), `ChargeTransactionPayment`) |
| Chain specs | `dev` / `openinfra-dev`: one authority (Alice), used by `make dev-up`. `local` / `openinfra-local`: Alice + Bob, used by the three-node testnet. Or a JSON spec file. |
| Node subcommands | the standard Substrate CLI, plus `benchmark pallet` (built with `--features runtime-benchmarks`) |

### Pallets

The index is the `#[runtime::pallet_index]` in `construct_runtime`. It is part of every signed call's encoding, so it never changes silently.

| Index | Pallet | What it does | Main calls |
|---:|---|---|---|
| 0–5 | `System`, `Timestamp`, `Sudo`, `Balances`, `Aura`, `Grandpa` | FRAME system pallets | |
| 10 | `pallet-provider-registry` | Provider identity, lifecycle and stake bonding ([ADR-036](docs/adr/036-provider-slashing-economics.md)) | `register_provider`, `set_status`, `bond_stake`, `request_unbond`, `withdraw_unbonded` |
| 11 | `pallet-resource-market` | Provider offers, zone/VM attributes and the committed-capacity ledger ([ADR-038 §4](docs/adr/038-on-chain-workload-orchestration.md)) | `announce_offer`, `remove_offer`, `declare_offer_attributes` |
| 12 | `pallet-openinfra-lease` | Lease records and their state machine (`Created → Active → Completed / Expired / Disputed`); terminal transitions release capacity | `create_lease`, `activate_lease` (provider), `request_completion` (consumer), `expire_lease` (anyone after the deadline), `dispute_lease` (consumer), `resolve_lease_dispute` (governance) |
| 13 | `pallet-reputation` | Per-provider reputation vectors and scores | `submit_score`, `update_vector`, `record_availability` |
| 14 | `pallet-openinfra-rewards` | Reward Points accounting | `claim_reward`, `settle_provider_reward` (ADR-047 §4; the root-gated `calculate_reward` was removed in ADR-047 §7 step 4) |
| 15 | `pallet-availability` | Heartbeats ([ADR-047 §3](docs/adr/047-validator-driven-challenges-and-derived-rewards.md): root-issued challenges removed — validator rounds are the challenge mechanism) | `submit_heartbeat` |
| 16 | `pallet-network-validator` | Validator identity, stake, evidence rounds (`MinQuorum` 3) and disputes ([ADR-011](docs/adr/011-network-validator-protocol.md)) | `register_validator`, `submit_evidence`, `close_round`, `dispute_round` |
| 17 | `pallet-escrow` | Lease payments: escrow, metering-gated payout, streaming settlement, disputes ([ADR-029](docs/adr/029-metering-billing-escrow-settlement.md)) | `fund_escrow`, `complete_and_payout`, `stream_settle`, `release_payout`, `dispute_escrow` |
| 18 | `pallet-provider-slashing` | Slashing stake for missed availability, with appeal ([ADR-036](docs/adr/036-provider-slashing-economics.md)) | `record_breach`, `appeal_slash`, `execute_slash` |
| 19 | `pallet-scheduling` | The on-chain scheduling decision and deploy confirmation ([ADR-038](docs/adr/038-on-chain-workload-orchestration.md)) | `schedule_workload`, `confirm_deployed_by_provider`, `abandon_unstarted_lease`, `set_on_chain_scheduling` |
| 20 | `pallet-transaction-payment` | Fee payment for signed calls ([ADR-046](docs/adr/046-transaction-fees-and-anti-spam.md)) | |
| 21 | `pallet-governance` | Validator-quorum governance, two thirds of the active validator set plus a timelock ([ADR-049](docs/adr/049-decentralized-identity-governance-validators.md)) | `propose`, `vote`, `execute`, `expire` |
| 22 | `pallet-mesh` | Membership of the peer-to-peer WireGuard mesh, by network ([ADR-065](docs/adr/065-p2p-wireguard-mesh.md)). The Agent's use of it is off by default. | see the pallet |
| 23 | `pallet-storage` | On-chain pointer to a tenant's sealed bucket manifest ([ADR-068](docs/adr/068-storage-nodes-and-encrypted-objects.md) and [ADR-074](docs/adr/074-replicated-manifest-and-onchain-pointer.md)) | see the pallet |
| 24 | `pallet-queue-registry` | Commitments-only registry of queues ([ADR-073](docs/adr/073-queue-registry-gate.md)) | see the pallet |
| 25 | `pallet-epoch` | On-chain epoch record that fences replicated volumes and database groups ([ADR-076](docs/adr/076-on-chain-epoch-record-fencing.md)) | see the pallet |
| 26 | `pallet-gateway` | Registry of bonded gateways for public ingress ([ADR-069](docs/adr/069-gateway-nodes-public-ingress.md)) | see the pallet |
| 27 | `pallet-keys` | Key rotation: the key that may act for an identity, while the identity stays put ([ADR-049](docs/adr/049-decentralized-identity-governance-validators.md) Amendment 6) | see the pallet |

`pallet-scheduling-benchmarks` is a separate crate holding the benchmark suites for `pallet-scheduling`, `pallet-lease` and `pallet-governance`. It is separate because the pallets it seeds would otherwise create a dependency cycle.

**On-chain scheduling is off by default** (see [`docs/feature-switches.md`](docs/feature-switches.md)). `OnChainSchedulingEnabled` is a governance-only switch (`pallet-governance`, `EnsureGovernance`, ADR-049 §8). While it is off, the Control Plane schedules off chain and creates leases with `create_lease`. Turning it on makes `schedule_workload` the authoritative path, with capacity reserved in `pallet-resource-market` and released by the lease terminal hook.

**Runtime rules.** These are binding, see [`AGENTS.md`](AGENTS.md) and [`blockchain/AGENTS.md`](blockchain/AGENTS.md):
- no floats, no unchecked arithmetic and no unbounded storage;
- an explicit origin check on every call;
- bump `spec_version` on **every** runtime code change, and `transaction_version` whenever call encoding changes;
- keep the Go bridge (`registrar.go`) and the Agent (`agent-chain` `EXPECTED_*_VERSION`) in lockstep. Drift tests in both enforce this.

For storage migrations, see [`blockchain/MIGRATION.md`](blockchain/MIGRATION.md).

## Repository layout

| Path | What it is |
|---|---|
| [`blockchain/`](blockchain/) | Substrate node, runtime and pallets (Rust workspace) |
| [`control-plane/`](control-plane/) | Go module `github.com/openinfra/network`. Binaries in `cmd/`, among them `controlplane`, `controlplane-admin`, `networkvalidator`, `workloadctl`, `tenantctl`, `gateway`, `portal`, `queuenode` and `frontendrelease`; packages in `internal/` (`providerjoin`, `scheduler`, `orchestrator`, `blockchainbridge`, `workloadapi`, `openstackapi`, `wireguard`, `dashboard`, …); SQL migrations in `migrations/` |
| [`provider-agent/`](provider-agent/) | Rust workspace in `crates/`: `agent-core` (identity, local state), `agent-api` (gRPC server), `agent-executor` (Docker/VM execution), `agent-inventory`, `agent-chain` (light client, verifier, chain writes), `agent-mesh` (WireGuard mesh), `agent-storage`, `agent-snapshot`, `agent-pgdb`, `agent-tls` (TLS policy), `agent-operator` and `agent-cli` (the `agent-cli` binary) |
| [`protocol/`](protocol/) | Protobuf contracts (`proto/openinfra/{shared,agent,controlplane}/v1`), the source of truth for every cross-process message. Generated Go is committed in `protocol/generated/go`. |
| [`deployments/`](deployments/) | Local Compose stack, three-node testnet, scripts and operator notes |
| [`tests/e2e/`](tests/e2e/) | End-to-end suites against the running stack |
| [`docs/`](docs/) | Architecture, designs and the [ADRs](docs/adr/) that record every accepted decision |

## Quick start

**Prerequisites:** Rust/Cargo, Go, Docker with Compose, GNU Make, `protoc`, Buf, Clang/LLVM and CMake. The blockchain image installs its own native build dependencies.

```bash
cp .env.example .env
make dev-up        # builds the stack and waits for every healthcheck
```

`make dev-up` starts these services:
- PostgreSQL and Redis;
- the Substrate node (`openinfra-dev`, RPC on `127.0.0.1:9944`);
- the mTLS Control Plane;
- a Provider Agent with `docker-socket-proxy`;
- a Network Validator;
- an IPFS node.

It also generates development certificates and keys, and registers the validator. Then join a provider from the host:

```bash
# paid path: the chain spec of the dev chain (written by make dev-up under deployments/local/chain/)
(cd provider-agent && cargo run -p agent-cli -- init --chain-spec ../deployments/local/chain/chain-spec-agent.json)
# not paid, publishes no offer and refuses new workloads: (cd provider-agent && cargo run -p agent-cli -- init --chain-mode off)
(set -a; . ./.env; set +a; cd provider-agent && cargo run -p agent-cli -- join)
```

| Check | How |
|---|---|
| Dashboard: providers, heartbeats, finalized chain progress, and the tenant submit and stop routes | <http://127.0.0.1:8080/dashboard/> |
| Chain health | `curl -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' http://127.0.0.1:9944/` |
| Stop, keeping data | `make dev-down` |
| Stop and wipe PostgreSQL, Redis, chain data and the generated Agent config | `make dev-clean` |

The main `agent-cli` subcommands are `init`, `doctor`, `join`, `start`, `heartbeat`, `pause` and `resume`. `status` is not implemented yet and only prints that it is missing. Run `agent-cli --help` for the rest. To run an Agent that serves on a reachable address, see [`deployments/provider-agent.md`](deployments/provider-agent.md).

### Larger local networks

- **Multi-node:** `COMPOSE_PROFILES=multi-node make dev-up` adds two more Provider Agents and two more Network Validators. You need three validators for a round to reach `MinQuorum` and update reputation. Pass the same prefix to `make dev-down` / `dev-clean`. See [`deployments/network-validator.md`](deployments/network-validator.md).
- **Three-node testnet with real GRANDPA finality:** Alice and Bob author blocks, with one observer node. See [`deployments/local/blockchain-testnet/`](deployments/local/blockchain-testnet/README.md).
- **Fault injection:** the `chaos` profile adds toxiproxy in front of PostgreSQL. Only the chaos E2E suite uses it.
- **Agent chain access:** [`deployments/scripts/enable-agent-chain-verify.sh`](deployments/scripts/enable-agent-chain-verify.sh) switches the dev Agent to `chain_mode: verify`.

## Testing

```bash
make fmt                 # cargo fmt --check + gofmt
make lint                # clippy -D warnings + go vet + buf lint
make test                # all three: make test-agent, make test-control-plane, make test-blockchain
make proto               # buf lint + generate; generated code must stay committed and in sync
```

Single tests:

```bash
cd blockchain && cargo test -p pallet-scheduling
cd provider-agent && cargo test -p agent-chain
cd control-plane && go test ./internal/providerjoin/ -run TestJoinCompletesOnlyWithValidSignature -v
```

The **E2E suites** in [`tests/e2e/suites/`](tests/e2e/suites/) run against the live Compose stack. There are about forty of them, numbered by feature. Use `make e2e` for all of them, or `tests/e2e/run.sh <suite>` for one, for example `tests/e2e/run.sh 00-happy-path`. [`tests/e2e/AGENTS.md`](tests/e2e/AGENTS.md) describes each suite and what it needs. A selection:

| Suite | Covers | In CI |
|---|---|---|
| `00-happy-path` | join → heartbeat → lease → workload `RUNNING` | no |
| `10-multi-provider-concurrency` | concurrent scheduling; quorum with `multi-node` | no |
| `20-chaos-injection` | PostgreSQL, Redis and Agent failures | no |
| `30-migrations-rollback` | SQL migrations up and down | **yes** |
| `40-content-addressed-frontend` | signed, IPFS-pinned dashboard releases | no |
| `50-nova-placement` | OpenStack Nova/Placement-compatible API | no |
| `60-agent-chain-verify` | Agent verify/pull against the chain | no |
| `70-agent-spec-delivery` | Spec delivery to a pull Agent, with the attested check | no |
| `76-secret-rotation` | Tenant secret rotation into a running workload | no |
| `90-kill-control-plane` | The Control-Plane-kill test (ADR-043 rows K1 to K9), reported row by row | no |
| `99-mesh` | The WireGuard mesh (needs a real host for the kernel check) | no |

A suite counts as proof of a feature only with a passing run to point to. The passing runs are listed in [`ROADMAP.md`](ROADMAP.md).

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs these jobs:
- `control-plane`, `provider-agent`, `protocol` and `blockchain`, each running fmt, lint and tests;
- `e2e-migrations`;
- `adr-048-denylist`, which refuses NIST curves;
- `console` and `tenant-sdk`;
- `benchmarks`, the runtime benchmarks.

## Security model

- **Transport.** mTLS everywhere between the Control Plane and Agents. Internal certificates are Ed25519 only (RSA is allowed only for browser-facing HTTPS), and only X25519 or hybrid X25519MLKEM768 key exchange. NIST curves are refused in Go, in rustls and on the node's p2p transport ([ADR-048](docs/adr/048-no-nist-p256.md)). An Agent takes commands only from the Portal keys its operator configured ([ADR-027 Amendment 1](docs/adr/027-mtls-pki-enrollment-rotation-revocation.md)).
- **Post-quantum migration.** Long-lived identities are moving to composite Ed25519 + ML-DSA signatures, and stored encryption to hybrid X25519 + ML-KEM ([ADR-050](docs/adr/050-post-quantum-hybrid-signatures.md)).
- **Workloads.** Every container gets CPU, memory and PID quotas, `cap_drop: ALL` and `no-new-privileges`. The Agent reaches Docker only through `docker-socket-proxy`.
- **`CAP_NET_ADMIN`.** The Agent holds this one capability, for the `tc` bandwidth limit of each workload ([ADR-025 §3](docs/adr/025-bandwidth-usage-reporting-and-rate-limit-enforcement.md)). What a container sends over its egress limit is dropped; a separate rule holds what it receives to the same rate. Where the Agent cannot run `tc`, the workload runs without these limits. **The egress limit is not enforced on the local Compose stack**; [what it would take](deployments/provider-agent.md#host-network-privilege).
- **What goes on chain.** Only hashes and commitments. Never tenant payloads, logs, secrets or personal data.

## Known limits

- **Not in production.** There is no public network and no real customer yet. Nothing here should be used to run paid workloads.
- **Roadmap.** v3.0 (decentralized Control Plane and data) is done. v4.0 (P2P mesh, private networks, gateway ingress and own domains) is done on a tested tree; the limits are in [`ROADMAP.md`](ROADMAP.md). The gateway does not listen publicly yet.
- **Off by default.** Optional features stay off unless an operator turns them on. These include the mesh, snapshots, VM execution, the image-layer mirror, secret sync, tenant networks, on-chain scheduling and the metering collector. Every switch and its default is in [`docs/feature-switches.md`](docs/feature-switches.md).
- **Development-only chain.** The genesis authorities are Alice (and Bob), the chain has a development `sudo` account. None of this is production governance or consensus.
- **The Control Plane is still on the critical path** for workload scheduling unless the on-chain switch is on, and for the parts of spec delivery that ADR-045 has not moved to the Agent yet. Every switch and its default is on [`docs/feature-switches.md`](docs/feature-switches.md).
- **The scheduler** (`control-plane/internal/scheduler`) is a minimal scorer, not the reputation-vector scheduler described in [`docs/`](docs/).
- **GPU** (ADR-054): inventory, the class list and Docker passthrough are on `main`. They have not been run on GPU hardware.
- **Not built:** Kubernetes ([#27](https://github.com/flo2517/openinfra/issues/27)) and token economics ([#353](https://github.com/flo2517/openinfra/issues/353)).
- **Security-relevant limits** are not listed here. A feature with such a limit needs a security review before use.

## Contributing

Read [`AGENTS.md`](AGENTS.md) first. It holds the frozen architecture, the security rules, the prohibited changes, and the merge-authority rule: the author of a change never merges it. Any structural change needs an accepted ADR in [`docs/adr/`](docs/adr/) before implementation.

## Licence

No licence has been chosen for OpenInfra itself yet. The Provider Agent links third-party GPL-3.0-or-later WITH Classpath-exception-2.0 crates (smoldot); see [`NOTICE`](NOTICE) and [`THIRD_PARTY_LICENSES/`](THIRD_PARTY_LICENSES/).
