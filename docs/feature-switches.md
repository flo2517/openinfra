# Feature switches

This page lists every switch on `main` that turns a feature on or off: where it is set, its default, what it turns on, what must be true before it is turned on, and the E2E suite that proves it. It was written from the code at `main` 8b5e4b47, not from the ADRs. If a switch is missing here, the code is the reference, and this page should be fixed.

Rules used on this page:

- **Default** is what the code does when the variable is unset. Where a Compose file sets a different value for development, the Compose value is named separately.
- **Proof** names the suite that exercises the switch. A suite is named as proof only when this page can point to a passing run. Otherwise the column says what is missing.
- A switch whose precondition is a security review says **needs a security review before use**. Do not turn it on until that review has been done.
- Development-only settings are listed so they can be recognised. They are never set on a real network.

## Control Plane (`control-plane/`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED` | Control Plane environment; `.env`; Compose | off (`""` and unparseable values keep it off). Compose sets `false` | The Control Plane schedules workloads through the chain's `schedule_workload` instead of the off-chain ranker. | The chain flag `OnChainSchedulingEnabled` is also on (below). With either flag off, the ranker is used. | Suite 60 (`deployments/tests/onchain-scheduling-compose.sh`). No passing run cited on this page. |
| `OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED` chain side: `OnChainSchedulingEnabled` (pallet-scheduling storage) | Chain, by the scheduling origin (`set_on_chain_scheduling`) | off (`false`) | The on-chain scheduler decides placements. Capacity is reserved in pallet-resource-market and released by the lease terminal hook. | The Control Plane flag above is also on. | Runtime test `on_chain_scheduling_end_to_end` (`blockchain/runtime/src/lib.rs`), and suite 60. |
| `OPENINFRA_METERING_COLLECTOR_ENABLED` | Control Plane environment | off | The Control Plane polls Agents for usage evidence on an interval (`OPENINFRA_METERING_COLLECTOR_INTERVAL_SECONDS`). | Nothing is priced until the owner sets the metering epoch (ADR-078). Until then, collected usage is recorded at zero. | No E2E suite on main. Unit tests in `internal/metering`. |
| `EVENT_LOG_ENABLED` | Control Plane environment | on. An unparseable value keeps it on | The Control Plane writes the event log alongside its database. Set to false to stop the dual write. | Nothing. | No suite is named for it on main. |
| `DASHBOARD_AUTH_RATE_LIMIT_PER_MINUTE` | Control Plane environment | 10 | Sets the per-address budget for dashboard login and challenge requests. | Nothing. | Unit tests in `internal/dashboard`. |
| `DASHBOARD_OVERVIEW_RATE_LIMIT_PER_MINUTE` | Control Plane environment | 120 | Sets the per-client budget for rebuilding the public overview. Cached pages cost nothing against it. | Nothing. | Unit tests in `internal/dashboard`. |
| `DASHBOARD_ALLOWED_LOGIN_ORIGINS` | Control Plane environment | empty (same origin only) | Lists the origins that may make credentialed dashboard requests. | Nothing. | Unit tests in `internal/dashboard`. |
| `OPENINFRA_TRUSTED_PROXIES` | Control Plane environment (see `.env.example`) | empty, which trusts no proxy | Names the reverse proxies whose `X-Forwarded-For` header the per-client limits believe. List one address per proxy. | A reverse proxy is in front of the Control Plane. Do not list a whole range. | Unit tests in `internal/clientaddr` and `internal/dashboard`. |
| `OPENINFRA_DEV_INSECURE`, `OPENINFRA_DEV_DASHBOARD_INSECURE`, `OPENINFRA_DEV_OPENSTACK_API_INSECURE` | Control Plane environment | off | Development relaxations of the listed services. | Development only. Never set on a real network. | Used by the development stack only. |

## Provider Agent (`provider-agent/`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OPENINFRA_AGENT_CHAIN_MODE` | Agent configuration; `.env`; Compose | `pull` for `agent-cli init` (code: `unwrap_or(ChainMode::Pull)`), and the container image according to the README. Some Compose services set `off`. | `off` is the unpaid mode, with no payout loop. `verify` checks each deploy against finalized chain state. `pull` also discovers the Agent's leases from the chain. | A chain spec file for `verify` and `pull`. | Suite 60 (verify and pull). Suite 70 runs a pull Agent. No passing run cited on this page. |
| `OPENINFRA_AGENT_ATTESTATION_ENABLED` | Agent environment | off (only the exact value `true` turns it on) | The Agent signs provider events (deploy and stop) with the composite key (ADR-039 Amendment 1, ADR-076). | The Control Plane serves `GetProviderSubjectHead` (PR #677, merged). **Needs a security review before use.** | Suite 70, attested row. Run 51367321685 (success) on 5cfdc0ac. |
| `OPENINFRA_MESH_ENABLED` | Agent environment | off | The Agent joins the WireGuard mesh (ADR-065). | A real-host run on kernel WireGuard. Only containers have been used so far. | Suite 99 (`tests/e2e/suites/99-mesh.sh`). No passing run cited on this page. |
| `OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV` | Agent environment | off | Development relaxation of the mesh's address check. | Development only. | Development only. |
| `OPENINFRA_SECRET_SYNC_ENABLED` and `OPENINFRA_SECRET_SYNC_INTERVAL_SECS` | Agent environment | off. The interval is floored by the Agent. | The Agent runs the secret-sync pass that pulls and applies secret updates (ADR-051 §4). | **Needs a security review before use.** | Suite 76 (`tests/e2e/suites/76-secret-rotation.sh`). No passing run cited on this page. |
| `OPENINFRA_AGENT_SNAPSHOTS_ENABLED` | Agent environment | off (only `1` or `true` turn it on) | The Agent takes snapshots under a pause (ADR-057). | **Needs a security review before use.** | The real-daemon pause tests run as a CI step on main. The snapshot switch itself has no suite on main. |
| `provider_snapshot_emission` (Agent configuration) | Agent configuration file | off | The Agent emits provider-attested snapshot entries at `PROVIDER_SNAPSHOT_INTERVAL` (ADR-039 §8, #213). | **Needs a security review before use.** | No E2E suite on main. |
| `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR` (and `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR_BIND`) | Agent environment | off | The Agent starts a loopback OCI mirror for image layers (ADR-077). | **Needs a security review before use.** | Suite 98 sets it (`tests/e2e/suites/98-serverless-functions.sh`). No passing run cited on this page. |
| `OPENINFRA_AGENT_VM_ENABLED` | Agent environment | off. The unit test asserts the default. | The Agent runs VM workloads (ADR-033). | A KVM host (issues #167 and #176 are open). | No suite on main. |
| `OPENINFRA_AGENT_TENANT_NETWORKS` | Agent environment; Compose | off (Compose sets `false`) | The workloads of one tenant can reach each other on a tenant network (ADR-065 K8). Workloads in no network get no tunnel. | Nothing on main. | No suite on main. |
| `OPENINFRA_WORKLOAD_ALLOW` | `agent-cli network-policy` argument or environment | empty (no extra ranges) | Opens the listed CIDR ranges to workloads when the policy is loaded with `nft`. Run it on the Docker host. | The host has the capability to load the policy. | No suite on main. |
| `OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV` | Agent environment; Compose sets `true` | off | Development setting for the disk quota. | Development only. Not for a real provider. | Used by the development stack and suite helpers. |

## Network Validator (`control-plane/cmd/networkvalidator`)

| Switch | Set in | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `VALIDATOR_DASHBOARD_FALLBACK` | Validator environment | `on` | `on` uses the dashboard address for a provider with no signed record. `off` never dials a provider without a signed record. | `off` needs mailboxes (`VALIDATOR_CHAIN_SPEC_FILE` or `VALIDATOR_ENDPOINT_MAILBOXES`). | Unit tests in `control-plane/cmd/networkvalidator`. |
| `VALIDATOR_SINGLE_MAILBOX_VERDICTS` | Validator environment | off (only `true` turns it on) | One mailbox can give a "no record" or refused verdict. | Test setting only. | Test setting only. |
| `VALIDATOR_ALLOW_PRIVATE_ENDPOINTS`, `VALIDATOR_ALLOW_HTTP_MAILBOXES`, `AGENT_ALLOW_HTTP_MAILBOXES` | Validator or Agent environment | off | Development relaxations of endpoint checks. | Development only. | Development only. |

## Chain (`blockchain/`)

| Switch | Set by | Default | What it turns on | Must be true first | Proof |
|---|---|---|---|---|---|
| `OnChainSchedulingEnabled` | `set_on_chain_scheduling` (pallet-scheduling, call index 3), behind the scheduling origin | `false` | See the Control Plane table above. | The Control Plane flag is also on. | See above. |
| Metering epoch (ADR-078) | The owner, through its chain configuration | unset | Starts the pricing of collected usage. | The owner sets it. Nothing is charged before then. | No suite on main. |

## Build-time switches

| Switch | Set in | Default | What it does |
|---|---|---|---|
| `SKIP_OPENINFRA_RUNTIME_WASM_BUILD` | Build environment (set to `1` in CI test jobs) | not set, so the runtime WASM is built | When set, the build skips rebuilding the runtime WASM. |
| Cargo feature `runtime-benchmarks` | `cargo build` | off | Builds the benchmark subcommand for `pallet-scheduling`, `pallet-lease` and `pallet-governance`. |

## Not listed

- Variables that only tests or regeneration scripts read (`OPENINFRA_REGENERATE_*`, `OPENINFRA_TEST_*`, `E2E_*`) are not feature switches.
- `OPENINFRA_PUBLIC_TESTNET_*` belongs to the public testnet scripts. It is not read by the services.
- Configuration paths and limits (`*_FILE`, `*_DIR`, `*_MAX_*`) set where things live, not whether a feature runs.
