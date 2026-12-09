# Provider Agent local service

The local Compose stack runs the Provider Agent as a near-unprivileged service: `cap_drop: ALL` plus one capability added back, `CAP_NET_ADMIN` (see "Host network privilege" below). `make dev-up` creates development-only certificates, then Compose builds the digest-pinned image. On its first start the entrypoint creates a mode `0600` Ed25519 seed and `config.yaml` under `deployments/local/agent/`, joins the Control Plane over mTLS, and starts signed heartbeats. The directory persists the identity, assigned provider ID, heartbeat sequence, and exact workload-to-container mappings across restarts.

The Agent listens on `127.0.0.1:50052` at the host boundary and advertises `https://provider-agent:50052` inside the Compose network. It starts only after the Control Plane and Docker proxy are healthy. Its healthcheck verifies persistent initialization and the local gRPC listener; application RPCs remain protected by mandatory mTLS.

## Host network privilege

ADR-025 §3 gives the Agent process `CAP_NET_ADMIN` (`cap_add: [NET_ADMIN]` in `docker-compose.yml`, added back after `cap_drop: ALL`) so it can run `tc qdisc replace ... tbf` against the host side of a workload's veth pair, enforcing that workload's reserved egress rate as a fourth quota alongside the CPU/memory/PID limits Docker's own `HostConfig` already applies. This is a standing capability increase for the Agent's own process, explicitly signed off (see the ADR's Status line) rather than self-accepted, because it is new privilege over host networking, not just the Docker socket access the Agent already had via the proxy. It does **not** extend to the workload containers the Agent creates: their own `HostConfig` keeps `cap_drop: ALL` / `no-new-privileges` independently, applied by `agent-executor` per container, unaffected by this Compose-level grant to the Agent's own process.

## Docker boundary

The Agent does **not** mount `/var/run/docker.sock`. A dedicated, digest-pinned socket proxy exposes only Docker container, image, info, version, ping, and required `POST` endpoints on the internal `docker-executor` network. Only the Agent joins that network; the Control Plane and other services cannot reach the proxy. The proxy alone mounts the socket. This reduces accidental API exposure but is not a complete authorization boundary: Docker container creation can still imply host-level impact, and access to the Docker socket remains root-equivalent. The proxy also needs a writable container layer to render its HAProxy configuration at boot. Do not expose port `2375`, reuse this development configuration on an untrusted host, or attach unrelated services to `docker-executor`.

Workloads retain Agent-enforced CPU, memory, PID, maximum-count, dropped-capability, and `no-new-privileges` controls. Images must already exist locally and be referenced by digest.

## Chain verification (issue #228 Phase A, ADR-044)

The Agent can verify every pushed `DeployRequest` against **finalized** chain state before the executor runs, and record its own deployment confirmation on chain with a provider-signed extrinsic. This is Phase A of [ADR-044](../docs/adr/044-agent-chain-access-and-pull-dispatch.md) (design: `docs/228-phase-a-design.md`); it ships behind `chain_mode`, whose rollout posture is ADR-044 §8's: **`off` by default** (today's behaviour, byte-identical deploy path), `verify` as an explicit opt-in, `pull` refused (Phase B, ADR-044 §4 — never silently treated as `verify`). Rollback is a config change back to `off`, never a runtime authority re-grant.

In `verify` mode, every push passes five gates before the executor is called (design §3): check 0 readiness (synced light client, runtime-version exact match, ADR-044 §5's lag gate), then `lease_authorized` (the lease exists at the verified finalized head, names this Agent's own account, is `Active`, and has not reached its `end`), `resource_hash_bound` (the push's definition+image re-hash to the lease's on-chain commitment), `limits_within_commitment`, and `no_foreign_confirmation`. Any failure is an explicit `FAILED_PRECONDITION` refusal carrying the **check's name** — never a silent fallback to trusting the push. After a successful deploy, the Agent submits `confirm_deployed_by_provider(lease_id)` itself, signed with its own identity key (the same Ed25519 key the bridge registered the provider under), and counts it as confirmed only after re-reading the marker from its own verified finalized state. A restart resumes unconfirmed running deployments from the chain (the restart rescan), so a killed Agent confirms exactly once.

### Trust anchors (what the verifier trusts, and what it never trusts)

- **The embedded light client verifies finality itself.** The default source (`light_client`) is smoldot-light: it connects to the chain spec's boot peers, verifies every GRANDPA justification against the authority set, and reads storage only at a verified finalized head. A malicious boot node can withhold or delay blocks — the lag gate turns that into an explicit refusal — but cannot forge finality, and the Agent never believes a peer's word about a finalized head or a storage value.
- **The boot-node list is a reachability trust anchor only.** The chain spec's `bootNodes` decide *who to dial*, nothing about what is true. The dev stack's spec carries the chain node's own p2p identity (discovered from its startup log — the node service does not pin `--node-key`); a production deployment should list ≥ 2 independent boot nodes (design §6's eclipse requirement — the single-node dev stack cannot demonstrate that, by its shape).
- **Never a third party's RPC.** No configuration path points the Agent at a Control-Plane- or Portal-run endpoint. The `operator_node` source (ADR-044 §1 source 2 — the operator's *own* node) is fenced at config load to loopback or a local socket, with ADR-048 §2's explicit rustls configuration for `https://`/`wss://`. The dev stack uses `light_client` against the chain's peers (OQ5's resolution), and there is **no separate submit endpoint**: the provider-signed confirmation rides the same smoldot p2p channel as the reads (design §2.1a/§4.2). A relay peer can drop or delay a transaction, never forge its effect.
- **Runtime drift is a refusal, not a surprise.** The finalized runtime's `spec_version`/`transaction_version` must exactly match the values in `ChainSettings.supported_*`; a mismatch refuses with `chain_readiness` and reports degraded. Those values are **currently read from config, not fixed at build time**. See *Known limitations* below.
- **Transport crypto is ADR-048-compliant by construction.** smoldot-light dials TCP/WebSocket with Noise (X25519/Ed25519) only; chain specs carrying `/quic*` or `/webrtc*` boot nodes (P-256 certificate auth, prohibited by ADR-048 §3) are dropped at config load, and a spec whose boot list would empty is refused.

### Known limitations (read before enabling `verify`)

- **The expected runtime version can be configured, not yet a build constant ([#276](https://github.com/flo2517/openinfra/issues/276), item 1).** The Agent decodes `Leases`, `ScheduledLeases` and `DeployConfirmations` with fixed layouts, and signs `confirm_deployed_by_provider` with a fixed pallet index and call index. Both are correct for exactly one runtime. **Never edit `supported_spec_version` / `supported_transaction_version` to make a refusal go away.** That does not adapt the Agent to a new runtime; it disables the only check against mis-decoding the lease that authorizes a deploy. When the chain's runtime changes, the fix is an Agent build that matches it. Until #276 lands, treat `verify` as a dev/test mode and do not recommend it to operators.
- **Licence notice not yet shipped ([#276](https://github.com/flo2517/openinfra/issues/276), item 2).** The Agent binary links smoldot-light / smoldot (GPL-3.0-or-later WITH Classpath-exception-2.0, per the ADR-044 licence amendment). The exact-version pin, the licence text and the NOTICE that must ship with a distributed binary are not in place yet. **Do not redistribute agent binaries or images** until they are.

### Opting the dev stack into `verify`

```bash
make dev-up                                    # stack up (default: chain_mode off)
deployments/scripts/enable-agent-chain-verify.sh   # export the spec + flip the config
docker compose --env-file .env -f deployments/docker-compose.yml restart provider-agent
```

The script (1) discovers the chain node's p2p identity from its logs, (2) exports the Agent's chain spec for the dev stack's chain (`openinfra-dev` — the chain the Compose control-plane writes its leases to) from the running stack's own node image, via `deployments/scripts/export-agent-chain-spec.sh --chain openinfra-dev`, and (3) flips `deployments/local/agent/config.yaml` to `chain_mode: verify` with `source: light_client`. The Compose agent service mounts `./local/chain` read-only at `/run/openinfra-chain` (the same directory `blockchain-node` already uses for the dev sudo key); the mount is inert until the opt-in runs. Rollback: set `chain_mode: off` back in that config and restart. The spec is environment-specific (embedded runtime WASM + the dev sudo key's genesis) and is never committed; regenerate it whenever the runtime changes.

**Sync mode, stated precisely:** the exported spec carries RAW genesis storage — smoldot computes the genesis state root itself and walks the chain from genesis via the boot peers (the mode slice 1's live integration ran on). The node produces no light-sync checkpoint yet, so a long-lived chain makes that walk the slow part; the node-side checkpoint is residual issue **#274** (named follow-up, `blockchain/` work). Until it lands, prefer a fresh or recently-cleaned chain (`make dev-clean`) for `verify` runs.

### E2E coverage

`tests/e2e/suites/60-agent-chain-verify.sh` carries the #228 E2E acceptance criteria Phase A can: a push whose lease was never finalized on chain is refused `lease_absent` (which also carries the "push-without-lease" row and the "not yet finalized" reading — reads target the finalized head only); a real lease of *another* provider pushed to this Agent is refused `lease_provider_mismatch` (ADR-044's compromised-pusher threat row); and the Agent is killed **literally** (SIGKILL) between local `RUNNING` and the on-chain confirmation, restarted, and its confirmation lands **exactly once** (ADR-044 required test 7's E2E half). The "push+pull deployed once" row is **Phase B** (ADR-044 §4 — the pull trigger does not exist yet) and the suite reports it as such, row by row, per ADR-043 §2 — never as a pass. `off`-mode equivalence is structural: the wiring is opt-in/default-off and no existing suite is modified; a full `tests/e2e/run.sh` matrix run proves it.

## Operations

```bash
make dev-up
docker compose --env-file .env -f deployments/docker-compose.yml ps provider-agent
docker compose --env-file .env -f deployments/docker-compose.yml logs provider-agent
make dev-down       # preserves local Agent identity/state
make dev-clean      # removes named volumes; deployments/local remains explicit local state
```

To deliberately reset only the development Agent identity, stop the stack and remove `deployments/local/agent/`. This is destructive and registers a new on-chain provider on the next start. Never commit that directory or the generated certificates.

## Multiple instances (`multi-node` profile)

`COMPOSE_PROFILES=multi-node make dev-up` starts two more Provider Agents, `provider-agent-2` and `provider-agent-3`, alongside the default `provider-agent` -- see the README's "Multi-provider, multi-validator local network" section for why (mainly: giving `networkvalidator`'s committee more than one provider to actually challenge, and the scheduler more than one candidate to rank). Each replica is an exact copy of this service's shape -- same security posture, same `docker-socket-proxy` dependency, same digest-pinned image -- differing only in its advertised endpoint (`https://provider-agent-2:50052`/`https://provider-agent-3:50052`), host port (`PROVIDER_AGENT_2_PORT`/`PROVIDER_AGENT_3_PORT`, defaulting to `50053`/`50054`), and state directory (`deployments/local/agent-2`/`deployments/local/agent-3`).

All instances share the one `docker-socket-proxy` from this document's "Docker boundary" section above: they all ultimately reach the same underlying host Docker daemon, distinguished only by container name/labels, not by any per-provider isolation. This is a deliberate simplification for local dev's actual purpose (observable multi-provider scheduling and multi-validator behavior), not a claim of real inter-provider isolation -- do not read multiple provider-agent instances as a security boundary between them. They also share the one agent-server certificate (`deployments/scripts/generate-dev-certs.sh` puts every instance's hostname in its SAN list), since the Control Plane's outbound TLS verification checks the dialed hostname against whichever certificate the Agent presents, not a per-instance identity.

To add a fourth instance, copy one of `provider-agent-2`/`provider-agent-3`'s blocks in `deployments/docker-compose.yml`, give it a new hostname/port/state directory, and add that hostname to the SAN list `generate-dev-certs.sh` builds for `agent-server.crt`.
