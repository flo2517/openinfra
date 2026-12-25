# Feature switches

This page lists the switches on `main` that turn a feature on or off: where each is set, its default, what it turns on, what must be true before it is turned on, and the E2E suite that proves it. It was built from the code at `main` 8030c4d1 (the environment variables and flags the binaries read, found by search, plus the Agent's configuration sections), not from the ADRs. If a switch is missing here, the code is the reference, and this page should be fixed.

Rules used on this page:

- **Default** is what the code does when the setting is unset. Where a Compose file sets a different value for development, the Compose value is named separately.
- **Proof** names the suite that exercises the switch, and only where a passing run is cited. Otherwise the column says what is missing.
- A switch whose precondition is a security review says **needs a security review before use**. Do not turn it on until that review has been done.
- Development-only settings are listed so they can be recognised. They are never set on a real network.
- Rows marked **needs #996** exist only once PR #996 is on `main`.

## Control Plane (`control-plane/`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED` | Control Plane environment; `.env`; Compose | off (`""` and unparseable values keep it off). Compose sets `false` | The Control Plane schedules workloads through the chain's `schedule_workload` instead of the off-chain ranker. | The chain flag `OnChainSchedulingEnabled` is also on (below). With either flag off, the ranker is used. | Suite 60 (`deployments/tests/onchain-scheduling-compose.sh`). No passing run cited on this page. |
| `OPENINFRA_METERING_COLLECTOR_ENABLED` | Control Plane environment | off | The Control Plane polls Agents for usage evidence on an interval (`OPENINFRA_METERING_COLLECTOR_INTERVAL_SECONDS`). | The metering epoch (below) is the only thing that prices usage. **Needs a security review before use.** | No E2E suite on main. Unit tests in `internal/metering`. |
| `EVENT_LOG_ENABLED` | Control Plane environment | on. An unparseable value keeps it on | The Control Plane writes the event log alongside its database. `false` stops the dual write. | Nothing. | No suite is named for it on main. |
| `DASHBOARD_AUTH_RATE_LIMIT_PER_MINUTE` | Control Plane environment | 10 | Sets the per-address budget for dashboard login and challenge requests. | Nothing. | Unit tests in `internal/dashboard`. |
| `DASHBOARD_OVERVIEW_RATE_LIMIT_PER_MINUTE` | Control Plane environment | 120 | Sets the per-client budget for rebuilding the public overview. Cached pages cost nothing against it. **Needs #996.** | #996 on `main`. | Unit tests in `internal/dashboard`. |
| `OPENINFRA_TRUSTED_PROXIES` | Control Plane environment (see `.env.example`) | empty, which trusts no proxy | Names the reverse proxies whose `X-Forwarded-For` header the per-client limits believe. One address per proxy. **Needs #996.** | #996 on `main`. A reverse proxy in front of the Control Plane. Do not list a whole range. | Unit tests in `internal/clientaddr` and `internal/dashboard`. |
| `DASHBOARD_ALLOWED_LOGIN_ORIGINS` | Control Plane environment | empty (same origin only) | Lists the origins that may make credentialed dashboard requests. | Nothing. | Unit tests in `internal/dashboard`. |
| `OPENINFRA_DEV_INSECURE`, `OPENINFRA_DEV_DASHBOARD_INSECURE`, `OPENINFRA_DEV_OPENSTACK_API_INSECURE` | Control Plane environment | off | Development relaxations of the listed services. | Development only. Never set on a real network. | Used by the development stack only. |

## Provider Agent (`provider-agent/`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OPENINFRA_AGENT_CHAIN_MODE` | Agent configuration; `.env`; Compose | `pull` for `agent-cli init` (code: `unwrap_or(ChainMode::Pull)`). Some Compose services set `off`. | `off` is the unpaid mode, with no payout loop. `verify` checks each deploy against finalized chain state. `pull` also discovers the Agent's leases from the chain. | A chain spec file for `verify` and `pull`. | Suite 60 (verify and pull). Suite 70 runs a pull Agent. No passing run cited on this page. |
| `AGENT_ENDPOINT_MAILBOXES` | Agent environment | empty | The mailboxes the Agent publishes its address to and reads peers' records from. Empty means no mailbox path. | A chain spec or the mailbox list, with `chain_mode` set. | Suite 99 uses mailboxes. No separate proof row. |
| `OPENINFRA_AGENT_ATTESTATION_ENABLED` | Agent environment | off (only the exact value `true` turns it on) | The Agent signs provider events (deploy and stop) with the composite key (ADR-039 Amendment 1). | The Control Plane serves `GetProviderSubjectHead` (PR #677, merged). **Needs a security review before use.** | Suite 70, attested row. Run 51367321685 (success) on 5cfdc0ac. |
| `OPENINFRA_MESH_ENABLED` | Agent environment; `[mesh] enabled` in the Agent configuration | off | The Agent joins the WireGuard mesh between a tenant's leases (ADR-065). | A real-host run on kernel WireGuard on separate machines. Not done. | Suite 99 (`tests/e2e/suites/99-mesh.sh`): run 51451725613 passed all 12 rows, with the two machines as containers on one host and kernel WireGuard. |
| `OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV` | Agent environment | off | Development relaxation of the mesh's address check. Suite 99 does not use it. | Development only. | Development only. |
| `OPENINFRA_AGENT_TENANT_NETWORKS` | Agent environment; Compose | off (Compose sets `false`) | Workloads of one tenant can reach each other on a tenant network (ADR-079). Workloads in no network get no tunnel. `OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS` lists accounts refused a network. | Nothing on main. | No suite on main. |
| `[tenant_listener] enabled` | Agent configuration | off | The Agent's listener for tenant requests on its own port (ADR-067). | **Needs a security review before use.** | No suite on main. |
| `[tenant_callers] enabled` | Agent configuration | off | The Agent accepts tenant calls through the K9 tenant-call reader. | **Needs a security review before use.** | Suite 70 covers the K9 reader. |
| Lease mirror listener (`enabled` in `ListenerConfig`, `lease_mirror.rs`) | Agent configuration | off. `serve` refuses to start while it is off | The Agent serves its finalized lease records to readers. The key name in the configuration file is not confirmed here. | **Needs a security review before use.** | No suite on main. |
| `[storage] enabled` and `[storage] write_grants` | Agent configuration | off | The storage node runs on its own port with its own TLS policy (ADR-068). `write_grants` lets it accept write grants. | **Needs a security review before use.** | No suite on main. |
| `[storage] challenges` and `[storage] commitment_min_bytes` | Agent configuration | off; the minimum size has no default and the Agent does not start without it | The storage node accepts its tenants' commitments on chain and answers validators' challenges on them (ADR-080). Needs `chain_mode` `verify` or `pull`. | Test networks only: nothing is paid for it. Validators need `VALIDATOR_STORAGE_LISTEN` set (`deployments/network-validator.md`). | Suite 105 (`tests/e2e/suites/105-storage-commitments.sh`), on a `fast-challenges` chain. |
| `[functions] enabled` | Agent configuration | off | The Agent runs serverless function workloads (ADR-061). | **Needs a security review before use.** | Suite 98 (`tests/e2e/suites/98-serverless-functions.sh`). No passing run cited on this page. |
| `OPENINFRA_SECRET_SYNC_ENABLED` and `OPENINFRA_SECRET_SYNC_INTERVAL_SECS` (and `[secret_sync] enabled`) | Agent environment | off. The interval is floored by the Agent. | The Agent runs the secret-sync pass that pulls and applies secret updates (ADR-051 §4). | **Needs a security review before use.** | Suite 76 (`tests/e2e/suites/76-secret-rotation.sh`). No passing run cited on this page. |
| `OPENINFRA_AGENT_SNAPSHOTS_ENABLED` | Agent environment | off (only `1` or `true` turn it on) | The Agent takes snapshots under a pause (ADR-057). | **Needs a security review before use.** | The real-daemon pause tests run as a CI step on main. The snapshot switch itself has no suite on main. |
| `provider_snapshot_emission` (Agent configuration key) | Agent configuration file | off | The Agent emits provider-attested snapshot entries at `provider_snapshot_interval` (ADR-039 §8, #213). | **Needs a security review before use.** | No E2E suite on main. |
| `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR` (and `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR_BIND`) | Agent environment | off | The Agent starts a loopback OCI mirror for image layers (ADR-077). | **Needs a security review before use.** | Suite 98 sets it. No passing run cited on this page. |
| `OPENINFRA_AGENT_VM_ENABLED` (and `[executor] vm_enabled`) | Agent environment | off | The Agent runs VM workloads (ADR-033). | A KVM host (issues #167 and #176 are open). | No suite on main. |

**Operators of the VM backend:** the Agent starts each VMM in its own process group, so a Ctrl-C to a foreground Agent does not end a running VM. systemd does not respect that: its default `KillMode=control-group` stops every process of the unit, VMMs included, when the unit stops or restarts. The Agent's unit must set `KillMode=process`, so that only the Agent gets the signal and its VMs keep running through a restart until their leases end.

If the isolation table (`openinfra_isolation`) is missing while VMs are left, the Agent stops those VMs: it does not restore the table. The table is not kept across a reboot, and neither are the VMs. The case only comes up when someone flushes the firewall rules by hand; load the table again before any VM is left running.
| `OPENINFRA_WORKLOAD_ALLOW` | `agent-cli network-policy` argument or environment | empty (no extra ranges) | Opens the listed CIDR ranges to workloads when the policy is loaded with `nft`. Run it on the Docker host. | The host has the capability to load the policy. | No suite on main. |
| `OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV` | Agent environment; Compose sets `true` | off | Development setting for the disk quota. | Development only. Not for a real provider. | Used by the development stack and suite helpers. |

## Network Validator (`control-plane/cmd/networkvalidator`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `VALIDATOR_STORAGE_LISTEN` and `VALIDATOR_STORAGE_SERVICE_ADDRESS` | Validator environment | unset; with one alone the validator does not start | The validator challenges stored objects: it listens for storage nodes and records its public address on chain (ADR-080). | Opening that port is the operator's decision. Test networks only. | Suite 105. |
| `VALIDATOR_DASHBOARD_FALLBACK` | Validator environment | `on` | `on` uses the dashboard address for a provider with no signed record. `off` never dials a provider without a signed record. | `off` needs mailboxes (`VALIDATOR_CHAIN_SPEC_FILE` or `VALIDATOR_ENDPOINT_MAILBOXES`). | Unit tests in `control-plane/cmd/networkvalidator`. |
| `VALIDATOR_ENDPOINT_MAILBOXES` | Validator environment | empty | The mailboxes the validator reads provider records from. | A chain spec or this list. | Unit tests in `control-plane/cmd/networkvalidator`. |
| `VALIDATOR_SINGLE_MAILBOX_VERDICTS` | Validator environment | off (only `true` turns it on) | One mailbox can give a "no record" or refused verdict. | Test setting only. | Test setting only. |
| `VALIDATOR_ALLOW_PRIVATE_ENDPOINTS`, `VALIDATOR_ALLOW_HTTP_MAILBOXES`, `AGENT_ALLOW_HTTP_MAILBOXES` | Validator or Agent environment | off | Development relaxations of endpoint checks. | Development only. | Development only. |

## Gateway (`control-plane/cmd/gateway`)

The gateway is a separate binary. It starts only with its flags, and listens on loopback unless an address is given.

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `-enable` | Command line | off. Without it the command exits and listens on nothing | Starts the gateway (ADR-069). | Its `-chain`, `-account`, `-transport-key`, `-consumer` and `-commitment` flags are set. **Needs a security review before use**: it reads the chain and listens for traffic. | No suite on main. |
| `-sni-listen` (with `-sni-name`) | Command line | empty (no SNI listener) | Routes one host name to the gateway's route. | `-enable`, and a loopback address. | No suite on main. |
| `-dev-loopback` | Command line | off | Allows loopback endpoints and plain HTTP signed reads to loopback. | Development only. | Development only. |

## Chain (`blockchain/`)

| Switch | Set by | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OnChainSchedulingEnabled` | `set_on_chain_scheduling` (pallet-scheduling, call index 3), behind the scheduling origin | `false` | See the Control Plane table above. | The Control Plane flag is also on. | See above. |
| Metering epoch (ADR-078) | `OPENINFRA_METERING_EPOCH`, Control Plane environment | unset | Starts the pricing of collected usage from that date. Until it is set, collected usage is recorded at zero. A date is accepted only before it arrives, is stored, and cannot then be changed or removed. Anyone reads it at `GET /api/v1/metering/epoch`. A statement is billed at most the workload's reservation over the time it ran since the last statement; network is billed only where bandwidth is reserved. | The owner sets it. **Needs a security review before use.** | No suite on main. |

## Build-time switches

| Switch | Set in | Default | What it does |
|---|---|---|---|
| `SKIP_OPENINFRA_RUNTIME_WASM_BUILD` | Build environment (set to `1` in CI test jobs) | not set, so the runtime WASM is built | When set, the build skips rebuilding the runtime WASM. |
| Cargo feature `runtime-benchmarks` | `cargo build` | off | Builds the benchmark subcommand for `pallet-scheduling`, `pallet-lease` and `pallet-governance`. |
| Cargo features `fast-governance` and `fast-challenges` | `cargo build`, or the node image's `NODE_FEATURES` | off | Shorten the chain's clocks for test stacks. Never for a release or a public network. |

## Not listed

- Variables that only tests or regeneration scripts read (`OPENINFRA_REGENERATE_*`, `OPENINFRA_TEST_*`, `E2E_*`) are not feature switches.
- `OPENINFRA_PUBLIC_TESTNET_*` belongs to the public testnet scripts. It is not read by the services.
- Configuration paths and limits (`*_FILE`, `*_DIR`, `*_MAX_*`) set where things live, not whether a feature runs.
- The queue node (`control-plane/cmd/queuenode`) is started by running it; it has no separate on/off flag. It is not yet described here.
