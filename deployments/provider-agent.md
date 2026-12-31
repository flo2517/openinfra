# Provider Agent local service

The local Compose stack runs the Provider Agent as a near-unprivileged service: `cap_drop: ALL` plus one capability added back, `CAP_NET_ADMIN` (see "Host network privilege" below). `make dev-up` creates development-only certificates, then Compose builds the digest-pinned image. On its first start the entrypoint creates a mode `0600` Ed25519 seed and `config.yaml` under `deployments/local/agent/`, joins the Control Plane over mTLS, and starts signed heartbeats. The directory persists the identity, assigned provider ID, heartbeat sequence, and exact workload-to-container mappings across restarts.

**Key file permissions.** The Agent creates `identity.key`, `identity.key.mldsa` and `encryption.key` with mode `0600`, and refuses to load any of them if the group or others have any access to it. The error names the file and the command that fixes it (`chmod 600 <file>`). This matters when you copy or restore a key: a plain copy, a Kubernetes secret mount at its default mode, or a Windows drive mounted in WSL without metadata shows a wider mode.

**State directory permissions.** The Agent sets the directory at `executor.state_path` to mode `0700` every time it opens it, and does not start if it cannot: that directory also holds its TLS private key. Give the Agent a directory of its own there, not one shared with other programs.

The Agent listens on `127.0.0.1:50052` at the host boundary and advertises `https://provider-agent:50052` inside the Compose network. It starts only after the Control Plane and Docker proxy are healthy. Its healthcheck verifies persistent initialization and the local gRPC listener; application RPCs remain protected by mandatory mTLS.

## Which Portals the Agent obeys

The Agent takes commands only from the Portal keys its operator configured, and from active Network Validators for their challenge RPCs ([ADR-027 Amendment 1](../docs/adr/027-mtls-pki-enrollment-rotation-revocation.md)). A certificate from the Control Plane's CA is not enough.

- Ask each Portal operator for the Portal key: `controlplane-admin portal-key` on the Portal host (it reads `AGENT_CLIENT_TLS_CERT_FILE`; the Control Plane also logs the key at start). With only the certificate file, `openssl x509 -in client.crt -noout -pubkey | openssl pkey -pubin -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'` gives the same value.
- List it in `config.yaml` under `control_plane.portal_keys`, or put one key per line in a file named by `control_plane.portal_keys_file` or `OPENINFRA_AGENT_PORTAL_KEYS_FILE`.
- To rotate, add the new key beside the old one, switch the Portal's certificate, then remove the old key. The running Agent re-reads its keys every 5 seconds; to revoke a key, remove it. An unreadable or malformed source pins no key until it is fixed. If the key file is bind-mounted alone into a container, edit it in place: replacing it leaves the container on the old file.
- `config.yaml` and the key file must belong to the Agent's user or root, and group and others must not be able to write them (`chmod go-w`). Otherwise the Agent refuses to start, or drops its keys while running. Files on a Windows drive mounted in WSL (`/mnt/c`) are writable by everyone by default, so keep them on the Linux file system. An existing `config.yaml` written under a umask such as `002` needs that `chmod go-w` once when upgrading.
- While the key file is being written in place, a read can catch it half-written; the Agent may then refuse Portals until the next read, a few seconds later. The Control Plane retries a refused deployment.
- To stop trusting a Portal altogether, remove its key **and** its address from `control_plane.endpoints`: the Portal the Agent heartbeats to supplies the validator list.
- Every key in `portal_keys` has the same rights over the node, including stopping workloads and deleting volumes that another Portal placed: **never share an Agent between owners through `portal_keys`.** Several Portals, of one owner or of several, are supported when each is declared one by one in `control_plane.portals`, with the chain account that signs its leases. With `portals`, VM workloads and `chain_mode: off` are refused, and usage collection and logs have not been tried with two Portals yet:

  ```yaml
  control_plane:
    endpoints: ["https://portal-a:50051", "https://portal-b:50051"]
    portals:
      - account: "<64 hex digits>"
        keys: ["<Portal key>"]
        endpoints: ["https://portal-a:50051"]
        server_name: "portal-a"
        ca_file: "/etc/openinfra/portal-a-ca.pem"
      - account: "<64 hex digits>"
        keys: ["<Portal key>"]
        endpoints: ["https://portal-b:50051"]
        server_name: "portal-b"
        ca_file: "/etc/openinfra/portal-b-ca.pem"
  ```

  A Portal then deploys, stops and deletes volumes only for leases of its account, and none may stop a workload a tenant leased on chain itself. It also reads the status and usage of its own account's workloads only, and the Agent's heartbeats and provider events tell each address about its account's workloads only. So every entry of `control_plane.endpoints` is named by exactly one Portal. A Portal's addresses are checked against its `server_name`, which no other group may have, in place of `TLS_SERVER_NAME`; `ca_file` replaces `TLS_CA_FILE` for them and, like `config.yaml`, must not be writable by another account. The Agent joins, heartbeats and renews with each Portal on its own, and each issues its own certificate: after setting `portals`, stop the Agent and run `openinfra-agent join` once, which joins them all. Leave `TLS_CERT_FILE` unset, since one static certificate would be presented to every Portal. A Portal whose heartbeats fail is refused new work (`chain_mode: verify`) without affecting the others. Giving an address to another Portal, or changing between `portal_keys` and `portals`, needs a restart; a running Agent refuses such a file and takes no Portal command until it is put back or restarted. The Agent joins a Portal of a group only over `https://` and only if that Portal binds the join to the TLS connection. Each Portal has its own queue of provider events: one that answers late delays its own only. A group with no `endpoints` is never heartbeated, so with `chain_mode: verify` it is never declared disconnected and its deployments are still taken. It needs `chain_mode: verify` or `pull`, does not yet work with `executor.vm_enabled`, and cannot be set beside `portal_keys` or `portal_keys_file` ([ADR-064 Amendment 2](../docs/adr/064-multiple-independent-portals.md)).
- A stop names the workload's lease, and the Agent refuses another one ([ADR-064 Amendment 1](../docs/adr/064-multiple-independent-portals.md)). While it pins several keys, it also refuses a stop that names no lease. So upgrade in this order: the Agents while each pins one key, then the Control Plane, then add the second key (the new key of a rotation included). Do not upgrade an Agent in the middle of a rotation while its Control Plane is older: its stops would be refused.

**Upgrading an existing Agent:** add the key before restarting on the new version. Without one, an Agent in `chain_mode: off` or `verify` refuses to start, and one in `pull` mode refuses every Portal command. `AGENT_TLS_CLIENT_CA_FILE` is no longer read. The local Compose stack needs nothing: `make dev-up` writes `deployments/local/certs/portal-public.hex` and the Agents read it.

## Host network privilege

ADR-025 §3 gives the Agent process `CAP_NET_ADMIN` (`cap_add: [NET_ADMIN]` in `docker-compose.yml`, added back after `cap_drop: ALL`) so it can run `tc` against the host side of a workload's veth pair. It puts two separate limits there, both at the workload's `--egress-mbps`: a policer on the interface's ingress drops what the workload **sends** over the rate (the egress limit), and a `tbf` queue holds what it **receives** to the same rate. The host needs `tc` (iproute2) and a kernel with the ingress qdisc, the `u32` filter and the `police` action. If a rule cannot be put, the Agent logs `rate limit not applied` and the workload runs without the limit. **The egress limit is not enforced on this Compose stack.** Enforcing it takes two changes, neither made yet: the provider image must install `tc` (`provider-agent/Dockerfile` installs `nftables` but not `tc`), and `NET_ADMIN` must be effective for the Agent's non-root user (`cap_add` in `docker-compose.yml` alone does not do that for a process that is not root). The Agent does not report whether the rule is in place, so the Neutron view shows `x_openinfra_enforced: false` for egress on every provider. This is a standing capability increase for the Agent's own process, explicitly signed off (see the ADR's Status line) rather than self-accepted, because it is new privilege over host networking, not just the Docker socket access the Agent already had via the proxy. It does **not** extend to the workload containers the Agent creates: their own `HostConfig` keeps `cap_drop: ALL` / `no-new-privileges` independently, applied by `agent-executor` per container, unaffected by this Compose-level grant to the Agent's own process.

Security groups (ADR-035) use the same capability, for `nft` rules on the host side of the veth pair. They need the kernel module `nf_conntrack_bridge` (`CONFIG_NF_CONNTRACK_BRIDGE`), the `conntrack` command (package `conntrack` or `conntrack-tools`; the image has it) and an Agent that manages the host's own network. Where either is missing, as in this Compose stack, the Agent logs it at start and refuses workloads with security groups; other workloads run.

## Workload network isolation

Workloads reach the internet, not the provider: by default the host, private and link-local ranges
(cloud metadata included) are refused ([ADR-079](../docs/adr/079-workload-isolation.md)). The Agent
refuses to deploy until the policy is loaded on the Docker host.

- **Compose:** the `workload-network-policy` service loads it and reloads it every 10 seconds. Open
  ranges with `PROVIDER_AGENT_WORKLOAD_ALLOW` in `.env` (comma-separated CIDRs).
- **Agent run natively:** `sudo openinfra-agent network-policy apply --watch 10`, under your service
  manager. `--allow CIDR` (repeatable) opens a range; `network-policy print` shows the rules.
- **A VM host needs the watcher to keep running.** It is a permanent service that restarts on failure
  (for example `Restart=always` in systemd). A one-shot `apply` followed by a flush of the nftables
  ruleset stops the VMs: the Agent shuts a VM down when its isolation rules are gone, and keeps the
  VM's disk. Start the Agent after the watcher has loaded the rules; a VM started while they are
  missing is refused with a message that names the missing table, and the start is retried.
- **Check:** `openinfra-agent doctor` prints `Network isolation: OK`.

The Agent probes with a small pinned busybox image (`executor.isolation_probe_image`). It pulls it at
start when it is not on the host yet, and publishes no new offer until it has it: without the probe,
no workload can start. A refused pull is logged and tried again, after 10 seconds at first and at
most 10 minutes. An offer that already stands and running workloads are left as they are, so a lower
capacity or a new price also waits for the image; `openinfra-agent pause` withdraws the offer in the
meantime. A host without registry access needs the image loaded beforehand.

## Networks between one tenant's workloads

Off by default. With `OPENINFRA_AGENT_TENANT_NETWORKS=true`, the workloads of one tenant reach each
other on a network of their own, by address or as `openinfra-<workload_id>` (ADR-079 §6). Only
specs delivered to the Agent have a tenant (chain mode `pull`): pushed deployments stay isolated.

- A tenant is an account, not a person. List in
  `OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS` (32-byte hex, comma-separated) every account that
  submits workloads for several people, such as a Control Plane or a reseller that delivers specs
  under its own account: their workloads then stay isolated from each other. With tenant networks
  on, the Agent does not start until the list is set: put the Control Plane's account in it, or
  `none` (`[]` in the configuration file) if no such account exists.
- A host holds 16 such networks, one per tenant. Docker's default address pools hold about 31
  networks in all, shared with anything else on the host; `default-address-pools` in `daemon.json`
  raises that.
- Reload the network policy with the current Agent first (`network-policy apply`): an older one does
  not cover these networks, and the deploy is refused.

## Disk quota

Every workload gets a size limit on its filesystem and on each of its volumes
(`executor.max_container_disk_mb` and `executor.max_volume_disk_mb`, 10 GiB each), and its logs are
capped. The Agent checks that the limit really stops writes and refuses to deploy otherwise
([ADR-079](../docs/adr/079-workload-isolation.md)). `openinfra-agent doctor` prints
`Disk quota: OK`.

Docker enforces both limits with the `overlay2` driver on XFS mounted with `pquota`. New Docker
Engine 29 installs use the containerd image store instead (`docker info` shows the storage driver
`overlayfs`), which accepts the size option and ignores it, on XFS too: switch to `overlay2` as
below. Images and containers kept by the containerd store are not visible after the switch.

To set that up with Docker Engine on Linux, WSL included (not Docker Desktop). Images, containers
and volumes already in `/var/lib/docker` are hidden by the new mount: move or back up what you need
first.

```bash
sudo apt-get install -y xfsprogs
sudo systemctl stop docker
sudo truncate -s 100G /var/lib/docker-xfs.img
sudo mkfs.xfs /var/lib/docker-xfs.img
sudo mount -o loop,pquota /var/lib/docker-xfs.img /var/lib/docker
echo '/var/lib/docker-xfs.img /var/lib/docker xfs loop,pquota 0 0' | sudo tee -a /etc/fstab
# /etc/docker/daemon.json:
#   { "storage-driver": "overlay2", "features": { "containerd-snapshotter": false } }
sudo systemctl start docker
```

**Development:** the Compose stack and the E2E suites set
`executor.allow_unenforced_disk_quota_dev`, which lets an ext4 host run workloads. The Agent ignores
it unless every Control Plane endpoint is local.

In a workload, `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf` are read-only: Docker keeps them
outside the quota. An image that rewrites them at start fails.

## Who may mount a volume

A deployment mounts only volumes that carry its own lease's consumer. The Agent records that account when it creates the volume. For a volume made earlier, it takes it from the leases of the records that mounted it; when no record shows it, the deployment is refused and the Agent's log names the volume.

Volumes are mounted in containers only. A deployment that names a volume with a VM, a function or a database is refused.

A volume is erased seven days after the last lease that mounted it is over ([ADR-034 Amendment 1](../docs/adr/034-cinder-block-storage.md)). The Agent counts from the moment the finalized chain shows every such lease over, erases only when the chain's clock and the host's have both passed seven days, and keeps the volume whenever it cannot read the chain (with `chain_mode: off` it always keeps it). A new lease that mounts the volume before then drops the count. Each erasure is logged. On an upgrade, volumes whose leases are already over start their seven days then. Before erasing, the Agent asks Docker: a volume that a container names, or that it did not make, is kept. An erasure that is cut is finished at a later pass, and a deployment that names a volume being erased or erased is refused until the volume is deleted.

One deployment names at most 8 volumes (`executor.max_volumes_per_deployment`), and one consumer account keeps at most 16 on an Agent (`executor.max_volumes_per_account`). A new volume is also refused when all the kept volumes, at `executor.max_volume_disk_mb` each, would not fit the disk the Agent offers. An existing volume is mounted as before.

## Docker boundary

Supported Docker Engine versions: 27, 28 and 29
([details](../docs/provider-agent/docker-executor.md#supported-docker-engine-versions)). The Agent
warns at start about any other version, and logs `NOT PAID` when it cannot measure a running workload.

**Image registries.** Docker pulls from the host's own network, so the Agent refuses an image whose registry resolves to a private, loopback or link-local address. `OPENINFRA_AGENT_PRIVATE_REGISTRIES` lists the ones you allow, separated by commas: `host:port`, or `host` for every port. A public registry can still send Docker to another address: until the host's firewall limits what Docker itself may reach, keep nothing unprotected on the host's private networks.

**Image layers default.** Image layers are on by default only where a layer source (`OPENINFRA_AGENT_IMAGE_LAYERS_STORAGE`), the Docker disk probe (`OPENINFRA_AGENT_DOCKER_DISK_PROBE`) and a disk limit (`OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES`) are all set. Otherwise they are off, and the Agent logs which case applies at start. `OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=true` or `=false` sets the switch explicitly, and an explicit value wins over the default.

With image layers on ([ADR-077](../docs/adr/077-image-layers-through-object-storage.md)), the Agent must measure the free space of Docker's disk. It does not mount Docker's data root. Each Agent service mounts an empty named volume, `openinfra-docker-probe`, at `/var/lib/openinfra-docker-probe`, and sets `OPENINFRA_AGENT_DOCKER_DISK_PROBE` to that path. A named volume lives under Docker's data root, so the probe measures the same disk. The Agent reads that folder with `statvfs` only and never writes to it. If the probe is on another disk than Docker's root, the Agent refuses it; when Docker's root cannot be read from inside the container, the probe is used and a warning is logged. If the Agent cannot measure either, it refuses to start with image layers on, so turn the layers off or fix the probe.

**Free disk needed with image layers on.** Ordinary image pulls hold their largest size on Docker's disk while they run, and layer pulls wait until that room is free. Docker does not report how much an unpacked layer will take, so the room is worked out from your own settings: the free space Docker's disk must keep above the floor, plus four ordinary pulls at once at `OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES` each (10 GiB by default), plus one layered image at twice `OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES` (10 GiB by default): its unpacked layers, and its compressed copy, which a gzip stream is never much larger than. The Agent works this out at start and logs a warning when the disk's total size is below it; images already stored are not counted in that figure. A layer pull that waits for this room says so and is tried again when the ordinary pulls end. It is tried again when the ordinary pulls end, until its start limit.

The development Compose files set `OPENINFRA_AGENT_DISK_FLOOR` to its minimum, 2 GiB (IL45), so a small development disk still runs. Every download is checked against the disk, layers on or off, so a real provider sets its own floor (see [docker-executor](../docs/provider-agent/docker-executor.md)).

The Agent does **not** mount `/var/run/docker.sock`. A dedicated, digest-pinned socket proxy exposes only Docker container, image, network, volume, info, version, ping, event and required `POST` endpoints on the internal `docker-executor` network ([what a proxy of your own has to allow, and why](../docs/provider-agent/docker-executor.md#what-a-socket-proxy-has-to-allow)). Only the Agent joins that network; the Control Plane and other services cannot reach the proxy. The proxy alone mounts the socket. This reduces accidental API exposure but is not a complete authorization boundary: Docker container creation can still imply host-level impact, and access to the Docker socket remains root-equivalent. The proxy also needs a writable container layer to render its HAProxy configuration at boot. Do not expose port `2375`, reuse this development configuration on an untrusted host, or attach unrelated services to `docker-executor`.

Workloads retain Agent-enforced CPU, memory, PID, maximum-count, dropped-capability, and `no-new-privileges` controls. Images must already exist locally and be referenced by digest.

## Chain verification (issue #228 Phase A, ADR-044)

The Agent can verify every pushed `DeployRequest` against **finalized** chain state before the executor runs, and record its own deployment confirmation on chain with a provider-signed extrinsic. This is Phase A of [ADR-044](../docs/adr/044-agent-chain-access-and-pull-dispatch.md) (design: `docs/228-phase-a-design.md`); it ships behind `chain_mode`, whose rollout posture is ADR-044 §8's: **`off` by default** (today's behaviour, byte-identical deploy path), `verify` as an explicit opt-in, `pull` as Phase B's opt-in (ADR-044 §4 — see "Phase B (pull) dispatch" below). Rollback is a config change back to `off`, never a runtime authority re-grant.

**Being paid requires `verify` or `pull`.** In those modes the Agent submits its own signed usage statements to the escrow. In `off` it submits nothing, and nobody else does it for it: the provider is not paid (ADR-029 Amendment 2 §8). A join reads the Agent's own chain in every mode, so an Agent in `off` joins only with its chain spec (`OPENINFRA_AGENT_CHAIN_SPEC_PATH` in the image, which writes `chain.chain_spec_path` into `config.yaml`); without it the join ends with an error that names the missing chain.

In `verify` mode, every push passes five gates before the executor is called (design §3): check 0 readiness (synced light client, runtime-version exact match, ADR-044 §5's lag gate), then `lease_authorized` (the lease exists at the verified finalized head, names this Agent's own account, is `Active`, and has not reached its `end`), `resource_hash_bound` (the push's definition+image re-hash to the lease's on-chain commitment), `limits_within_commitment`, and `no_foreign_confirmation`. Any failure is an explicit `FAILED_PRECONDITION` refusal carrying the **check's name** — never a silent fallback to trusting the push. After a successful deploy, the Agent submits `confirm_deployed_by_provider(lease_id)` itself, signed with its own identity key (the same Ed25519 key the bridge registered the provider under), and counts it as confirmed only after re-reading the marker from its own verified finalized state. A restart resumes unconfirmed running deployments from the chain (the restart rescan), so a killed Agent confirms exactly once.

### Trust anchors (what the verifier trusts, and what it never trusts)

- **The embedded light client verifies finality itself.** The default source (`light_client`) is smoldot-light: it connects to the chain spec's boot peers, verifies every GRANDPA justification against the authority set, and reads storage only at a verified finalized head. A malicious boot node can withhold or delay blocks — the lag gate turns that into an explicit refusal — but cannot forge finality, and the Agent never believes a peer's word about a finalized head or a storage value.
- **The boot-node list is a reachability trust anchor only.** The chain spec's `bootNodes` decide *who to dial*, nothing about what is true. The dev stack's spec carries the chain node's own p2p identity (discovered from its startup log — the node service does not pin `--node-key`); a production deployment should list ≥ 2 independent boot nodes (design §6's eclipse requirement — the single-node dev stack cannot demonstrate that, by its shape).
- **Never a third party's RPC.** No configuration path points the Agent at a Control-Plane- or Portal-run endpoint. The `operator_node` source (ADR-044 §1 source 2 — the operator's *own* node) is fenced at config load to loopback or a local socket, with ADR-048 §2's explicit rustls configuration for `https://`/`wss://`. The dev stack uses `light_client` against the chain's peers (OQ5's resolution), and there is **no separate submit endpoint**: the provider-signed confirmation rides the same smoldot p2p channel as the reads (design §2.1a/§4.2). A relay peer can drop or delay a transaction, never forge its effect.
- **Runtime drift is a refusal, not a surprise.** The finalized runtime's `spec_version`/`transaction_version` must exactly match the values this Agent build was compiled for — `agent-chain`'s `EXPECTED_SPEC_VERSION`/`EXPECTED_TRANSACTION_VERSION` build constants (issue #276 item 1 removed them from config); a mismatch refuses with `chain_readiness` and reports degraded. The constants are guarded by a drift test that parses `blockchain/runtime/src/lib.rs` at build time, and the fixed layouts/call encodings behind them by golden-byte fixtures — see *The encoding contract and its guards* below.
- **Transport crypto is ADR-048-compliant by construction.** smoldot-light dials TCP/WebSocket with Noise (X25519/Ed25519) only; chain specs carrying `/quic*` or `/webrtc*` boot nodes (P-256 certificate auth, prohibited by ADR-048 §3) are dropped at config load, and a spec whose boot list would empty is refused.

### The encoding contract and its guards (issue #276)

The Agent's fixed storage layouts (`Lease` 105 B, `SchedulingRecord` 88 B, `DeployConfirmations` 4 B), its two signed call encodings (`confirm_deployed_by_provider`, and `pull` mode's autonomous `abandon_unstarted_lease`), and its map enumeration prefixes are correct for exactly one runtime. Three things guard that contract:

- **The expected runtime versions are build constants** (`agent-chain`'s `EXPECTED_SPEC_VERSION` / `EXPECTED_TRANSACTION_VERSION`), not config ([#276](https://github.com/flo2517/openinfra/issues/276), item 1): the `supported_spec_version` / `supported_transaction_version` config fields no longer exist — a config still carrying them is ignored. When the chain's runtime moves, this Agent is refused by the readiness gate until it is rebuilt against the new runtime: update the constants (a drift test parses `blockchain/runtime/src/lib.rs` and fails the build on mismatch), regenerate the golden-byte fixtures, and redeploy. There is no config knob to silence a refusal anymore — that was the point of the fix.
- **Golden-byte fixtures pin the encodings across the two workspaces** (`provider-agent/crates/agent-chain/testdata/runtime-fixtures/`, generated by the runtime's own test from the REAL runtime structs — the two workspaces cannot share types, so the committed bytes are the contract): the runtime suite and the Agent suite independently regenerate/decode the same files, so an encoding drift fails a test suite instead of mis-decoding a lease in the field.
- **The smoldot licence obligations ship** ([#276](https://github.com/flo2517/openinfra/issues/276), item 2; ADR-044 Status-section licence amendment): `smoldot-light` is pinned exactly (`=0.17.2`) with the transitive `smoldot` 0.19.4 lockfile-pinned and asserted by a CI `cargo tree` check, and the root `NOTICE` + `THIRD_PARTY_LICENSES/` (GPL-3.0 text, Classpath exception, exact versions, Corresponding Source pointers) are copied into the Agent image at `/usr/local/share/openinfra/`. A binary distributed outside the image must ship both alongside it (GPL-3.0 §6).

### Opting the dev stack into `verify`

```bash
make dev-up AGENT_CHAIN_MODE=verify           # stack up (the default is pull)
deployments/scripts/enable-agent-chain-verify.sh   # export the spec + flip the config
docker compose --env-file .env -f deployments/docker-compose.yml restart provider-agent
```

The script (1) checks that the chain node runs, (2) calls `export-dev-agent-chain-spec.sh`, which discovers the chain node's p2p identity from its logs and exports the Agent's chain spec for the dev stack's chain (`openinfra-dev` — the chain the Compose control-plane writes its leases to) from the running stack's own node image, via `deployments/scripts/export-agent-chain-spec.sh --chain openinfra-dev`, and (3) flips `deployments/local/agent/config.yaml` to `chain_mode: verify` with `source: light_client`. The Compose agent service mounts `./local/chain` read-only at `/run/openinfra-chain` (the same directory `blockchain-node` already uses for the dev sudo key); the mount is inert until the opt-in runs. Rollback: set `chain_mode: off` back in that config and restart. The spec is environment-specific (embedded runtime WASM + the dev sudo key's genesis, and since issue #312 the dev funder key's genesis endowment for `openinfra-dev`) and is never committed; regenerate it whenever the runtime changes.

**Sync mode, stated precisely:** the exported spec carries RAW genesis storage — smoldot computes the genesis state root itself and walks the chain from genesis via the boot peers (the mode slice 1's live integration ran on). On a long chain, smoldot does not replay every block: it **warp-syncs over GRANDPA** using the proofs the node already serves (`WarpSyncConfig::WithProvider`, `blockchain/node/src/service.rs`). No spec-embedded checkpoint is needed, and none can be produced: smoldot's `lightSyncState` format is BABE-only and this chain is Aura + GRANDPA ([#274](https://github.com/flo2517/openinfra/issues/274), closed by #292; pinned by `provider-agent/crates/agent-chain/tests/light_sync_state_checkpoint.rs`). Do not use `export-agent-chain-spec.sh --rpc-endpoint` for the Agent: it replaces `genesis.raw` with `stateRootHash`, which smoldot refuses without a checkpoint.

### E2E coverage

`tests/e2e/suites/60-agent-chain-verify.sh` carries the #228 E2E acceptance criteria: a push whose lease was never finalized on chain is refused `lease_absent` (which also carries the "push-without-lease" row and the "not yet finalized" reading — reads target the finalized head only); a real lease of *another* provider pushed to this Agent is refused `lease_provider_mismatch` (ADR-044's compromised-pusher threat row); the Agent is killed **literally** (SIGKILL) between local `RUNNING` and the on-chain confirmation, restarted, and its confirmation lands **exactly once** (ADR-044 required test 7's E2E half); and a disposable **pull-mode** Agent (Phase B) is the suite's only schedulable candidate for a submitted workload — the verified push deploys it while the Agent's finalized-chain watch loop discovers the same lease and converges on the local record, so push+pull deploy **exactly once** (asserted at the watcher's convergence log, the Control Plane's view, and the Docker container count). The rows are reported row by row per ADR-043 §2. `off`-mode equivalence is structural: the wiring is opt-in/default-off and no existing suite is modified; a full `tests/e2e/run.sh` matrix run proves it.

### Eclipse rule for the light client (ADR-044 Amendment 5)

The light client checks finality and state itself, so a boot peer cannot forge either. Keeping the Agent on a stale but valid view is the remaining risk, and the eclipse rule raises its cost. It needs two settings in the `chain:` section of `config.yaml`:

- `chain_spec_sha256`: the sha256 (hex) of the chain spec file. The Agent refuses to start if the file does not match. Without it the Agent is *unpinned*, which counts as below the rule.
- `min_boot_peers` (default 2): the number of distinct boot peers the spec must list. Peers are distinct when neither their peer id nor their address was already counted.

`eclipse_enforcement` is `warn` by default in this release. Below the rule the Agent logs `ECLIPSE_RISK` and keeps taking new work. With `refuse` it refuses new deployments on both paths until the rule is met. Running workloads and signed stops are never affected.

Two configured peers do not prove two honest ones. Finality proofs protect against forged state. The rule only makes keeping an Agent on stale state more expensive. The staleness bound (`max_finality_stale_secs`) refuses new work on its own in every mode.

The staleness bound covers a finalized head that stops. It does not cover a head that is slowed down: a head that still moves, for example one block per limit, counts as healthy while each new block arrives inside the limit. A check on the finalized block's timestamp for that case is planned as a separate change.

### Phase B (pull) dispatch — `chain_mode: pull` (ADR-044 §4, issue #228)

`pull` is Phase B's mode: **verify's checks and confirmations, plus the watch loop and the fail-closed abandon path**. The Agent then learns what to run from **finalized chain state**, not from the Control Plane:

- **The watch loop** (`agent-chain`'s `pull.rs`) polls the verified finalized head at the block cadence and enumerates the two lease maps — `pallet-scheduling::ScheduledLeases` (the on-chain scheduling path; the storage equivalent of the `WorkloadScheduled` event, written in the same atomic dispatch) and `pallet-lease::Leases` (the off-chain path) — discovering the leases naming this Agent's account. Slice 1's readiness gates (runtime-version exact match, `MaxFinalityLag`, wall-clock staleness) are applied to the pull path: a stale or unverified view skips the cycle, never acts on a guess. Every read targets the verified finalized head, so a forged or unfinalized lease is never discoverable. The discovery is bounded (paged enumeration with a loud truncation warning past the bound — fail closed: an undiscovered lease is never deployed or abandoned).
- **Dual-mode idempotence**: a lease the Agent already deployed (a durable `WorkloadRecord` for its `lease_id`) is never re-dispatched — a pushed `DeployRequest` and a pulled lease for the same `lease_id` converge on ONE deployment (the executor's `reserve_workload` idempotency is the downstream seam).
- **Fail-closed abandonment**: an on-chain-scheduled lease with no spec by `scheduled_at + DeploymentTimeout` is abandoned through the existing **permissionless** `abandon_unstarted_lease` path (`agent-chain`'s `abandon.rs` — ADR-044 §2's write-set row 2, reusing the merged extrinsic; no new on-chain call). The runtime's own checks are the authority (record exists, unconfirmed, timeout elapsed); the Agent's watcher mirrors them to avoid wasted submissions and never abandons a terminal or disputed lease (its capacity release is the terminal hook's / dispute resolution's business). The Control Plane does not have to notice.
- **The spec source stays untrusted — and now it arrives encrypted (ADR-045, issue #229 slice 2).** A discovered lease commits only to `resource_hash` (the spec's v2 commitment); the spec body arrives through ADR-045 §4's mailbox channel — see "Spec delivery" below. The watcher polls the lease's delivery locators (plus the operator-configured mailboxes), the Agent opens the HPKE envelope and verifies the commitment before ANY deploy decision; a mismatched spec is refused by name, and an undelivered one still fails closed through the abandonment bullet above. Off-chain-path leases hold no on-chain capacity, so they have no abandon target (`abandon_unstarted_lease` would return `UnknownLease`) — their lifecycle belongs to the Control Plane's own ledger, and their deploy trigger remains the verified push path.
- **ADR-044 §5 amends ADR-028 §2 for this mode**: the deploy handler's Control Plane disconnect gate is **dropped** in `pull` mode — losing the Control Plane no longer stops a provider from taking work; the chain's readiness gate is what gates new work. `stop` stays exempt, as always. `off`/`verify` keep ADR-028's gate exactly.
- **Fees (ADR-044 §7)**: the precondition named there is met. ADR-046 (#298) put fees, holds and `MaxPendingPerConsumer` on the Agent's and the tenant's extrinsics, so a pull-mode Agent needs a funded account (`deployments/scripts/fund-dev-providers.sh` on the dev stack). Whether `pull` may be the default on a public network is ADR-044 Amendment 2's exit criteria, not this document's.

`agent-cli init --chain-spec <path>` (ADR-044 Amendment 2) writes `chain_mode: pull` with the spec's absolute path, after loading and validating the spec. `pull` is the default, so `init` without `--chain-spec` refuses and says that a chain spec file is missing; `init --chain-mode off` is the explicit rollback, it logs that the provider will not be paid, and `init --chain-spec <path> --chain-mode verify` picks verify. An existing `config.yaml` is never rewritten by a later release.

**Getting paid.** In `off` the Agent starts no payout loop and no partial statement (ADR-029 Amendments 1 and 2), so a provider left in `off` is not paid. It also takes no new work: it publishes no offer, withdraws one left on the chain when it starts, and refuses new deployments with `chain_mode_off`. Workloads that already run go on, and storage, joining and the one-shot commands still work (ADR-044 Amendment 8). `agent-cli start` and `join` log and print that warning, and `agent-cli doctor` shows a `Payment:` line. In `verify` and `pull` the Agent also needs `chain.payment` with at least one price above zero: without it, it refuses to start, unless the configured chain spec says the chain is a development one (`chainType` `Development` or `Local`). An existing `config.yaml` without it has to be completed before the upgrade. For the container image, the default is `pull`: set `OPENINFRA_AGENT_CHAIN_SPEC_PATH` (a mounted chain spec file) to get a `pull` config on first start, and `OPENINFRA_AGENT_CHAIN_MODE=verify` to choose verify instead. Without a spec the first start is refused with a message naming the missing file, unless `OPENINFRA_AGENT_CHAIN_MODE=off` is set explicitly (the rollback; the entrypoint then warns that the provider will not be paid). The Compose stack sets `off` for its first start only, because the chain does not exist yet, and `make dev-up` moves the config to `pull` after activation.

Rollout and upgrade path (ADR-044 Amendment 2). An install is in `off`, `verify` or `pull`, and any of the three moves to any other by one config edit and a restart. The machinery is the same for all of them: the exported chain spec, the `light_client` source against the chain's peers, the `./local/chain` mount.

| From | To `pull` | Back |
|---|---|---|
| A fresh dev stack | `make dev-up` (default `pull`) | `make dev-up AGENT_CHAIN_MODE=off` after `make dev-clean` (not paid, and it refuses new workloads), or edit the line below |
| A running stack in `off` or `verify` | `deployments/scripts/enable-agent-chain-verify.sh --mode pull`, then `docker compose restart provider-agent` | set `chain_mode: off` in `deployments/local/agent/config.yaml`, restart |
| An Agent outside Compose | `agent-cli init --chain-spec <path>` for a new install (`init --chain-mode off` to roll back); for an existing `config.yaml` set `chain.chain_mode: pull` and `chain.chain_spec_path` by hand (a later release never rewrites a config) | `chain.chain_mode: off`, restart |

`make dev-up` exports the spec in every chain mode (`deployments/scripts/export-dev-agent-chain-spec.sh`) before the Agent's first config is written, and restarts the Agent so that config gets its chain section. An existing dev config written before this change has no chain section, so an Agent in `off` cannot join with it: add `chain:` with `chain_mode: off`, `source: light_client` and `chain_spec_path` (the exported spec) to `deployments/local/agent/config.yaml`, then restart. A fresh dev stack writes it on its own.

The script refuses a `chain_spec_path` that points somewhere else and a `chain_mode` line it does not know; it never guesses. Its `--self-test` proves those contracts on fixture configs. A pushed `DeployRequest` is still accepted in `pull` when it matches a finalized lease, so a Control Plane that still pushes keeps working during the move. `pull` became the default for `make dev-up`, `agent-cli init` and the container image on 2026-12-23, ahead of the full proof: decided by the coordinator under Florian's delegation, since Florian asked to merge v4.0 first and test it as a whole afterwards (suite 90 in `pull` was still running at that time). The manual workflow "E2E suites (manual)" takes an `agent_chain_mode` input to run the suites in either mode; the CI dev-stack action still defaults to `off` until that run is green.

### Spec delivery — the tenant-signed path (ADR-045 §3-§4, issue #229 slice 2)

In `pull` mode the Agent also runs the **delivery side** of [ADR-045](../docs/adr/045-tenant-identity-and-spec-delivery.md): tenants sign `schedule_workload` themselves (they become the lease's `consumer`), seal their workload spec to the provider's published encryption key with HPKE (the X-Wing hybrid KEM — ADR-050 §2 stage 0), and deliver the envelope through untrusted **mailboxes**; the Agent polls, opens, verifies the v2 commitment against the finalized lease, and deploys. No Control Plane is anywhere in that path.

- **The Agent's encryption key.** On first start in a chain mode, the Agent generates an X-Wing key pair (the 32-byte decapsulation seed persists at `chain.encryption_key_path`, default `encryption.key` next to `identity.key`, mode 0600 — the seed never leaves the host) and publishes its 1216-byte public half on chain through the provider-signed `set_encryption_key` call (`agent-chain`'s `encryption.rs`), retrying on a 30 s cadence until the finalized chain carries it. A provider **without** a published key is not eligible for v2 workloads — the chain enforces that (ADR-045 §3), so the publication is load-bearing. Rotating it is `agent-cli rotate-key` (below). Erasure is the rotation plus deleting the replaced seed: every envelope sealed to that seed becomes unreadable (ADR-045 §6).
- **Rotating the encryption key (ADR-045 §6, issue #793).** `agent-cli rotate-key` rotates the signing key and then replaces the encryption seed: a new seed is generated, and the replaced one is kept in `<encryption.key>.previous` (the same directory, mode 0600) so that running leases still open. Then restart the Agent: it publishes the new public key on chain, and until that is finalized, tenants keep sealing to the old one as before. Keep the `.previous` file while a lease sealed to the old key still runs, and while any snapshot or managed database still needs its wrapped key. Deleting `.previous` is the erasure step, and it cannot be undone. After it:
  - a spec sealed to the old key no longer opens, so a lease that started before the rotation cannot be restarted from its envelope;
  - a snapshot taken before the rotation cannot be restored from its wrapped key (ADR-057), and a managed database member's key sealed to the old key cannot be opened (ADR-058);
  - a secret delivered before the rotation stays sealed to the old key: a running workload that needs it again must be given the new value.

  Nothing on chain links the old encryption key to the new one; the chain keeps only the current public key.
- **What else `rotate-key` replaces.** The ML-DSA seed (`identity.key.mldsa`) is replaced in the same run, so both halves of the composite key are new. The old seed is not kept. The old composite public key is added to `identity.key.composite.history`: it is public, and logs stored before the rotation verify under it only. Whoever pins this provider's composite key (a gateway, or a tenant that reads logs with `--pin`) needs a new statement: run `agent-cli provider-key-statement`. The TLS key files of the host are not replaced. If the run stops part way, `identity.key.rotating` stays. Run `rotate-key` again or start the Agent: either one finishes the rotation, and each key is replaced once. Don't delete that file.
- **Mailboxes.** A mailbox (`control-plane/cmd/mailbox`, package `internal/mailbox`) is the small untrusted delivery service ADR-045 §4 names: `PUT /envelopes/{lease_id}` (accepted only for a lease that exists in finalized state, is not confirmed, is not terminal, and holds no envelope yet; bounded to 256 KiB; **and** carrying the lease `consumer`'s signature — the `X-OpenInfra-Consumer-Signature` header: the runtime's `MultiSignature` shape, Ed25519 or Sr25519, over `sha256("openinfra-envelope-signature-v1\0" || genesis || lease_id || sha256(envelope))` — ADR-045 Amendment 1: first-write-wins from anyone became consumer-signed only, which is what closes mailbox squatting at the source; the consumer is read from the same finalized `Leases` read acceptance already performs, and an unverifiable lease is a refused PUT) and `GET /envelopes/{lease_id}` (200 / 404 / 410-deleted-at-confirmation-or-terminal). It holds ciphertext only, signs nothing, and deletes envelopes by observing the chain (lazily per Get + a background sweep) — deletion is best-effort by design; the erasure mechanism is key rotation. Anyone may run one, including the tenant. A PUT makes the mailbox read the chain before it can check the signature, so those reads are bounded: a lease and its key are read once per finalized head, `--lease-lookups-per-second` (50) limits the leases read for all sources together (503 past it; two fifths of it are kept for sources that sent a PUT with a valid signature in the last day, at most 4 sources for each lease), and `--unproven-puts-per-source` (60 a minute) limits the PUTs of one source address that carry no valid signature (429 past it). A PUT with a valid signature does not count in the last one. The Agent dials `http://` mailbox locators only in this slice (the envelope's security does not ride the transport; an `https://` locator is refused loudly, never dialled over an implicit TLS default — ADR-048's posture); a TLS mailbox transport is future work.
- **The Agent's polling.** The pull watcher polls, for each awaiting-spec on-chain-scheduled lease: the lease's on-chain `delivery` locators (the `schedule_workload` argument's storage, `pallet_scheduling::DeliveryLocators` — written by `schedule_workload`'s bounded `delivery` argument, #296 merged) **plus** the operator-configured mailboxes (`chain.mailboxes` in `config.yaml`, a list of `http://host:port` or `https://host:port` base URLs; an `https://` one is verified against the PEM file `chain.mailbox_ca_files` names for it, one for each mailbox in the same order or one for all, with no other authority. The secret-sync pass does not dial `https://` mailboxes yet). The first envelope that opens under the lease- and chain-bound `info` (`"openinfra-spec-envelope-v2\0" || genesis_hash || lease_id`) is verified: `spec_hash_v2(spec_bytes)` must equal the finalized lease's `resource_hash` — a mismatch is a **named refusal** (`SPEC HASH MISMATCH`, logged once per lease), never a deploy. The spec's limits are then bounded by the on-chain committed capacity (check 3's on-chain branch, J7's rounding), and the deploy rides the same executor + confirmation queue the push path uses. The chain fills the lease-sourced fields (`lease_id`, `lease_end` — estimated from the chain's own clock at the finalized head plus the block-time mirror, `scheduling_block_hash`), never the spec body. **Privacy note, stated honestly:** a tenant-chosen mailbox learns the chosen provider's IP — the Agent dials whatever `http://host` the tenant names on-chain, and that mailbox's operator sees the polling source. That is inherent to pull-from-tenant-mailbox (ADR-045 §4); operators who care should poll only their own configured mailboxes (`chain.mailboxes`) and treat tenant-named locators as a disclosure they accept. **Locator address hardening (#300, implemented):** the tenant names the locators, so their *addresses* are untrusted input too — an on-chain locator is resolved **once**, every answer is checked against the documented non-public table (`agent-chain`'s `non_public_address_reason`: loopback, RFC 1918, link-local incl. `169.254.169.254`, CGNAT `100.64/10`, the IPv6 analogues — `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped, ...), and the Agent then connects to the **checked resolved IP**, never the hostname (a second, rebound DNS answer can never reach the socket). A locator that fails the policy is a **skipped candidate** (named, logged — never a veto: the no-veto loop stands). Operator-configured mailboxes are **exempt** (the operator configured them). The dev/E2E opt-in is `chain.allow_non_public_locators_dev` (`config.yaml`, **DEFAULT `false`**) — it lets a local stack (the Compose dev stack's mailbox is a loopback/container address) dial non-public addresses, loudly warned at startup and per dial. **Dangerous: never set it in production** — a non-public locator would otherwise become dialable by whoever writes the on-chain `delivery` argument (the Agent's own metadata services, LAN services and docker-socket-proxy are the classic targets).
- **Fail closed.** An undelivered spec still fails closed through `DeploymentTimeout` → the permissionless `abandon_unstarted_lease` (the Phase B bullet above — unchanged, and the timeout check stays FIRST: a lease past its timeout is abandoned, never deployed). The `DeliveryTimeout`-style per-attempt bounds (HTTP timeout, 256 KiB body cap, a timeout on finding the spec that does not cover the deploy itself) keep a slow or hostile mailbox from stalling the watcher.
- **The tenant side.** `control-plane/cmd/tenantctl` is the tenant's own client (it runs tenant-side and holds the tenant's Ed25519 wallet seed — "a Portal never signs for the tenant", ADR-045 §1): it builds the spec (the pinned serialization: 32-byte salt ‖ proto3-encoded `DeployRequest` — `pkg/tenantclient/spec.go`), computes the v2 commitment (`blockchainbridge.CanonicalSpecHashV2`, #291's formula), signs + submits `schedule_workload(spec_hash, …, delivery)`, waits for the finalized decision, reads the provider's published key, seals, signs the envelope for PutEnvelope with the same key (ADR-045 Amendment 1 — one signing serves every locator: the signature binds genesis + lease_id + the envelope's hash), and PUTs the signed envelope to every locator. A retry after a partial delivery re-runs with the **same `--salt-hex`** (the same bytes are the same request — ADR-038 §2's idempotency; a 409 on re-PUT means already delivered). `tenantctl put-envelope --wallet … --chain … --mailbox … --lease-id … --envelope <file>` signs + PUTs an **already-sealed** envelope (the E2E suite's mismatch row uses it).
- **E2E coverage.** `tests/e2e/suites/70-agent-spec-delivery.sh` carries the #229 ACs: submission with **no Control Plane running** (the suite stops it; the tenant signs, the mailbox delivers, the Agent deploys and confirms — asserted at tenantctl's report, the Agent's log, the on-chain confirmation marker, and the container count), **mismatched spec refused** (a sealed-but-undelivered spec A, a delivered spec B, the Agent's `SPEC HASH MISMATCH` refusal + no container), and **withheld spec fails closed** (a dead locator: the lease stays awaiting, nothing deploys, nothing releases early — the timeout→abandon→release half is proven by agent-chain's pull.rs integration tests, the full ~3.4 h E2E wait being a named residual outside every suite's budget). The suite is gated on the stack and on the delivery runtime being deployed (it fails loudly, by name, otherwise — the same posture as suite 60's blocked rows).

## Storage node (ADR-068)

The Agent can hold tenants' encrypted blobs ([ADR-068](../docs/adr/068-storage-nodes-and-encrypted-objects.md), slice 1 of #58). It is **off by default**, meant for test networks, takes no payment and **promises no retention**. It only ever stores ciphertext. Tenants use it with `tenantctl object` ([tenant guide](object-storage.md)).

```yaml
storage:
  enabled: true
  listen_address: 0.0.0.0:50060   # default 127.0.0.1:50060
  quota_bytes: 100000000000       # total held by the node
  max_concurrent_streams: 16
  tenants:                        # the only clients served
    - public_key: "<64 hex digits: the tenant's Ed25519 storage client key>"
      quota_bytes: 10000000000
      # grant_key_id: "<64 hex digits>"   # lets this tenant grant reads to other keys
  # path: /var/lib/openinfra-storage   # default: <executor.state_path>-storage
  # advertised_address: storage.example.org:50060   # publishes it, for good; see below
```

- Both sides authenticate with TLS 1.3 (X25519MLKEM768 or X25519, Ed25519 only). The node's certificate is over the Agent's identity key, so a client can compare it with the provider's `public_key` in the finalized registry. No certificate authority or Control Plane is involved.
- A mistake in the section (unknown key, zero quota, no tenant, a port already in use) stops the Agent's start.
- The quota is subtracted from the storage capacity the Agent advertises. The figures are read at each heartbeat; the on-chain offer is read once at start.
- Quotas count disk use: each blob counts its size and its leaf cache, rounded up to 4 KiB. A blob below 65,552 bytes (the smallest object) is refused. A held blob can be sent again to repair it even when the quota is full, one at a time per tenant.
- The node shares the Agent's process, so it bounds itself: 8 connections and, with several tenants, half of the streams per tenant; 128 connections in total; 8 pending handshakes per source (an IPv4 address or an IPv6 /64). Tenants behind one source share that last limit.
- **Read grants** ([ADR-068 Amendment 1](../docs/adr/068-storage-nodes-and-encrypted-objects.md)): with `grant_key_id` (what `tenantctl object grant-key` prints), a tenant can let another key read named blobs until a date. Grants also need `chain_mode: verify` or `pull` (see above): the node reads the grant's lease on the chain at each call, serves only its provider's key while the lease runs, and reuses an answer for 6 seconds (a failed read for 1). With `chain_mode: off` it serves no grant and says so at start. On a node that reads the chain, any Ed25519 key gets through the TLS handshake, and is served only with a grant that verifies or as the key in force of a listed tenant (next point). Such readers have their own bounds: 16 connections, 2 per key, 4 per source (an IPv4 address or an IPv6 /64), 8 per IPv6 /48, 2 calls at once per key, half of the node's streams in total. A connection has 5 seconds to show a valid grant; when a bound is reached, a new one replaces the oldest that has shown none. In 4 seconds a source gets at most 4 new places and a /48 at most 8, so agents that share one of these share that rate. A forged grant (malformed, another reader's, unlisted key, bad signature) ends its connection, and one whose grants get nothing more is closed after 16 minutes. Their reads are not counted against the tenant's connections or streams. A grant is served up to four times the bytes it names. A node with `chain_mode: off` accepts the listed tenant keys only. Removing the id and restarting ends every grant of that tenant.
- **A tenant that changes its key** (`tenantctl keys rotate`, [ADR-068 Amendment 5](../docs/adr/068-storage-nodes-and-encrypted-objects.md)): with `chain_mode: verify` or `pull` you change nothing. The listed `public_key` names the tenant's chain account, and the node takes whichever key is in force for it on the finalized chain: for its own calls, read grants and write grants, with the same names, quota and limits. The replaced key makes no more calls of its own; grants it signed are still taken for 28,800 finalized blocks after the change. So the tenant's own calls now wait while the chain cannot be read. A new key connects in a reader's place, within the reader bounds above, until it has shown whose it is. With `chain_mode: off`, change `public_key` and `grant_key_id` by hand, and move the tenant's directory under `blobs/` and `named/` to the new key.
- **Write grants** ([ADR-068 Amendment 2](../docs/adr/068-storage-nodes-and-encrypted-objects.md), proposed): off by default. With `storage.write_grants: true`, a tenant with a `grant_key_id` may allow one Agent to store a lease's sealed logs on this node, up to the grant's limits per day and in total, inside the tenant's quota. It needs `chain_mode: verify` or `pull`. The writer is no tenant, so it shares the reader connections and their bounds above. Limits and quota count what a write takes on disk, 12 KiB for the smallest. The accepted names are kept in `<storage directory>/named/`, count against the tenant's quota, and are bounded per storage key (one per KiB of its quota, 1,000,000 at most); they stay when their bytes are deleted. A tenant that reaches the bound needs you to remove the journal of an ended lease (`named/<key>/<lease>.log`) and restart. Back the directory up with the blobs.
- **Storage challenges** ([ADR-080](../docs/adr/080-storage-possession-challenges.md)): off by default, and nothing pays for it yet, so for test networks only. With `storage.challenges: true` and `chain_mode: verify` or `pull`, the node accepts the commitments its tenants propose on chain (`tenantctl object commit`) and answers the validators' challenges on them. Set `storage.commitment_min_bytes`, the smallest commitment the node accepts: it has no default and the Agent does not start without it. Give each such tenant its chain `account` (64 hex digits) in `storage.tenants`, at most 64 of them. A blob under an accepted commitment cannot be deleted, by the tenant either, until the commitment has ended. Back `<path>/commitments/` up with the blobs. Each challenge is recorded in `<path>/answers/`, with the answer and the leaves sent, for 4 days, to show in a dispute: about 100 MB a day on a node that is challenged, about 400 MB with 64 commitments. These records are outside `quota_bytes`. Their leaves take at most `storage.answers_max_bytes`, 2 GiB by default, in equal shares between the validators, a fifth at most each; a validator's oldest leaves make room for its new ones, and the Agent logs it. What the validator and the node signed, about 1 KB a challenge, is kept the 4 days whatever the cap.
- Blobs are files under `<path>/blobs/<tenant key>/<blob id>`. Removing a tenant from the list stops serving their blobs but does not delete them: delete the tenant's directory to reclaim the space.
- To turn it off, set `enabled: false` and restart.

### Being found (ADR-068 Amendment 3)

By default a tenant must be told your node's address. With `storage.advertised_address` (`host:port`), the Agent signs that address with its identity key and sends it to the network's mailboxes (those of the [endpoint records](../docs/provider-agent/endpoint-records.md), or `AGENT_ENDPOINT_MAILBOXES`), so that tenants can find the node.

**What you publish is public for good.** Anyone who knows your provider account can read the address, and can keep it for ever: turning the setting off stops new records, and the last one expires after a day, but nobody who read it forgets it. Do not set it to a home address you do not want tied to your account. It is separate from `agent.advertised_endpoint`: setting one does not set the other.

- It needs `chain_mode: verify` or `pull` and mailboxes; without them the Agent logs an error and publishes nothing.
- Tenants' tools refuse private and local addresses, so the Agent does not start with one. A test network sets `storage.allow_private_address: true`.
- Being found does not admit anyone: the node still serves only the tenants of its list.
- A new address, or a rotated key, takes effect at the next restart. A mailbox takes the record once it has read your key from the chain.

## Secrets directory (ADR-051 §5)

The Agent writes tenant secrets under `OPENINFRA_AGENT_SECRETS_DIR` (default `/run/openinfra/secrets`).
The directory must be memory-backed, and it must be owner-only: the Agent refuses a base that group or
others can access. If you mount a tmpfs there by hand, give it the owner-only mode:

    tmpfs /run/openinfra/secrets tmpfs size=16m,mode=0700 0 0

An existing base with a wider mode is refused with the same message; fix it with `chmod 700 <base>`.

## GPU passthrough (ADR-054)

Off by default. To let workloads use GPUs, the host needs the NVIDIA driver, the NVIDIA Container Toolkit registered with Docker, and `nvidia-smi` visible to the Agent process. Then set in `config.yaml`:

```yaml
executor:
  gpu_passthrough: true
```

A workload asks for whole GPUs by count (`tenantctl submit --gpu-count`); the Agent picks the devices and gives each to one workload at a time. If discovery fails, or too few GPUs are free, the deploy is refused. The chain places GPU requests on providers with enough free GPUs. This has not been exercised on GPU hardware.

## Operations

```bash
make dev-up
docker compose --env-file .env -f deployments/docker-compose.yml ps provider-agent
docker compose --env-file .env -f deployments/docker-compose.yml logs provider-agent
make dev-down       # preserves local Agent identity/state
make dev-clean      # removes named volumes AND the generated Agent config.yaml(s)
                    # (issue #316: the config carries the previous stack's provider
                    # id; the entrypoint only rejoins on a null id -- a fresh stack
                    # needs the generated config reset)
```

`make dev-clean` keeps `deployments/local`'s durable state: the Agent
identity (`identity.key`), the development certificates and `.env`. The
next `make dev-up` regenerates `config.yaml` (null id) and the Agent
joins fresh with the SAME identity -- the same chain account re-registers
on the fresh chain (ADR-044 §1.2), so no manual step is needed (issue
#316). To deliberately reset the Agent identity itself (a NEW chain
account, a NEW on-chain provider), stop the stack and remove
`deployments/local/agent/` -- that is destructive and registers a new
on-chain provider on the next start. Never commit that directory or the
generated certificates.

## Multiple instances (`multi-node` profile)

`COMPOSE_PROFILES=multi-node make dev-up` starts two more Provider Agents, `provider-agent-2` and `provider-agent-3`, alongside the default `provider-agent` -- see the README's "Multi-provider, multi-validator local network" section for why (mainly: giving `networkvalidator`'s committee more than one provider to actually challenge, and the scheduler more than one candidate to rank). Each replica is an exact copy of this service's shape -- same security posture, same `docker-socket-proxy` dependency, same digest-pinned image -- differing only in its advertised endpoint (`https://provider-agent-2:50052`/`https://provider-agent-3:50052`), host port (`PROVIDER_AGENT_2_PORT`/`PROVIDER_AGENT_3_PORT`, defaulting to `50053`/`50054`), and state directory (`deployments/local/agent-2`/`deployments/local/agent-3`).

All instances share the one `docker-socket-proxy` from this document's "Docker boundary" section above: they all ultimately reach the same underlying host Docker daemon, distinguished only by container name/labels, not by any per-provider isolation. This is a deliberate simplification for local dev's actual purpose (observable multi-provider scheduling and multi-validator behavior), not a claim of real inter-provider isolation -- do not read multiple provider-agent instances as a security boundary between them. They also share the one agent-server certificate (`deployments/scripts/generate-dev-certs.sh` puts every instance's hostname in its SAN list), since the Control Plane's outbound TLS verification checks the dialed hostname against whichever certificate the Agent presents, not a per-instance identity.

To add a fourth instance, copy one of `provider-agent-2`/`provider-agent-3`'s blocks in `deployments/docker-compose.yml`, give it a new hostname/port/state directory, and add that hostname to the SAN list `generate-dev-certs.sh` builds for `agent-server.crt`.

## A wrong chain node stored a block far ahead

The Control Plane keeps the highest block it has read for any provider's key in force, and refuses any join whose chain head is older than that block. If a node once reported a head far ahead of the real chain, the stored block stays ahead: no join is accepted and no fresh key in force is stored until the real chain reaches that block again. Once the real chain gets there, joins resume and the stored state recovers on the next read. Do not work around this by editing the database: point the Control Plane at the real chain, wait for it to reach the stored block, and retry the join.

## Upgrading an Agent to the new certificate record

Update every Control Plane first, and every portal that issues certificates: an older one issues certificates without a record, and the
Agent that gets one is refused. Then, for each Agent, one at a time: stop the Agent, update it, run `join` once (it stores the new
certificate and keeps the Agent's identity and config), and start the Agent again. Check that it heartbeats again before you go on to
the next one. A certificate that has no record is refused until its Agent joins again; the automatic rejoin comes in a later release.
