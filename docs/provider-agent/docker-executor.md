# Docker Executor

The Provider Agent is the only component allowed to operate Docker. A deployment is acknowledged only after Docker inspection reports the exact container as running.

## Local Policy

`config.yaml` contains an `executor` section. Defaults limit the Agent to eight concurrent workloads, eight CPU cores and 16 GiB per workload, with 128 PIDs per container. Every request must include UUID workload and lease identifiers plus positive CPU and memory limits within this policy.

```yaml
executor:
  state_path: .openinfra-state
  max_workloads: 8
  max_cpu_cores: 8.0
  max_memory_mb: 16384
  pids_limit: 128
```

An order that declares no outgoing limit gets `default_egress_mbps` (100 Mbit/s by default). It must be above 0, or the Agent refuses to start; a provider whose `max_egress_mbps` is lower gives its maximum instead. `OPENINFRA_AGENT_DEFAULT_EGRESS_MBPS` sets it too. A VM gets the same limit. A managed database's container gets its outgoing limit at each start, as a workload does. Customers are told the limit in [Outgoing limit](../guides/outgoing-limit.md).

```yaml
executor:
  max_egress_mbps: 10000
  default_egress_mbps: 100
```

Docker receives `NanoCpus`, memory and equal memory-swap limits, the PID limit, `no-new-privileges`, `cap-drop=ALL`, an init process, and exact OpenInfra ownership labels. Image references containing whitespace or a URL scheme are rejected.

If the image isn't already present locally, `create()` pulls it once (bounded by a 3-minute timeout) on the first `404` and retries `create()` exactly once -- issue #154, confirmed live: a workload with a valid, correctly digest-pinned image reference got stuck retrying forever because nothing ever pulled it. A second `404` after a successful pull, or a pull failure/timeout, is surfaced as-is and not retried again here.

`cap-drop=ALL` + `no-new-privileges` means any image whose entrypoint needs root-level filesystem setup on first boot (the official `postgres`, `mysql`, `mongo` images all `chown`/`chmod` their data directory before dropping privileges) will fail to start under this policy -- confirmed live with `postgres`. Use an image built to run as its final non-root user from the start (e.g. Bitnami's variants), or one with no such setup step (e.g. `registry.k8s.io/pause`), for anything beyond a quick platform smoke test. The stock `nginx` image is one of them: its entrypoint `chown`s `/var/cache/nginx` at start and exits with `Operation not permitted`; `nginxinc/nginx-unprivileged` runs without that step and listens on port 8080.

## Persistence and Recovery

Sled stores a versioned workload record containing the request fingerprint, phase, and exact `container_id`. A repeated deployment with the same fingerprint returns the existing running container; a different payload for the same workload is rejected. Stop and status operations resolve only this persisted ID and never search by name or substring.

At startup, the Agent inspects every persisted container. Running containers return to `Running`; unavailable containers become `Lost`; incomplete records without a container become `Failed`. A retry can resume a known created container without creating a duplicate. Label-based orphan adoption after a crash between Docker creation and persistence is not implemented yet.

### When the chain starts over

Lease numbers start again on a new chain, for example when a testnet is reset. Each record names the
genesis hash of its chain, and a lease only sees records of its own chain. A chain that starts over from
the same spec file has the same genesis, so the Agent also compares each record with the finalized lease of
its number. Restart the Agent after a chain was reset: what already runs is compared when it starts.

A wrong `chain.chain_spec_path` looks exactly like a chain that started over. So when the Agent finds
workloads of another chain that are not over, it stops nothing, takes no new work, and logs `THIS AGENT IS ON
ANOTHER CHAIN` every ten minutes with the genesis it is on.

While the question is open the Agent does not publish or renew its offer. An offer already on that chain
stays there: leases may still be scheduled to it, are not started, and time out, which costs this provider
some of its score. So answer soon, or run `agent-cli pause` to withdraw the offer meanwhile (see
[Pause a provider](#pause-a-provider)).

- **The chain spec is wrong.** Put the right file back and restart the Agent. The workloads never stopped.
- **The chain really changed.** With the Agent running, name the new chain:

  ```bash
  agent-cli confirm-chain --genesis-hex <genesis from the log>
  ```

  Any other genesis is refused. The Agent then stops the old workloads and takes new work. It keeps their
  containers or VMs, volumes and secrets until the end of their lease, and at least 24 hours, then removes
  them. They use disk space until then. A record with no known lease end is kept until you remove it.
- **You confirmed by mistake.** Go back to the right chain within that time: a workload whose lease still
  runs is started again from the container it had. A VM needs a new deploy request. Each change of chain
  needs its own confirmation.

A workload whose own lease term ends is removed as usual, on any chain.

`chain.stop_other_chain_workloads: true` skips the question. It is off by default and meant for test stacks
(`make dev-up` sets it): with it, one start on a wrong chain spec stops every workload.

A record is the lease's own when the lease carries the same commitment, which covers a random salt. It is
set aside when the provider, tenant or commitment differs, or when no such lease exists on an up-to-date
node. While the node is still syncing, a missing lease means nothing, and a workload set aside for a missing
lease is taken back if that lease is found. On another chain the record is compared again. An older Agent's
record that nothing decides keeps its lease number, runs until its own lease's end, and the log names it
with `nothing on this one proves which it is from`. Functions stored by an older Agent cannot be compared
and are set aside.

No lease is handled before the chain has given its genesis. With `chain_mode: off` there is no chain to
compare with and nothing changes.

## Supported Docker Engine versions

The Agent is tested with Docker Engine 27, 28 and 29. It logs the version it finds at start, and
warns when it is another one. Docker's answers change between versions, and the Agent counts CPU and
memory from them: when it cannot, the workload keeps running but nothing is charged for it. The Agent
then logs `NOT PAID` from the third failed reading in a row, and says so again about every half hour.
Look for that line after a Docker upgrade.

## Validation

```bash
OPENINFRA_TEST_DOCKER_IMAGE=<local-image-with-sh> cargo test -p agent-executor docker_integration_measures_a_running_workload
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
OPENINFRA_TEST_DOCKER_IMAGE=<local-image> cargo test -p agent-executor docker_integration_applies_mandatory_controls
OPENINFRA_TEST_DOCKER_PULL_IMAGE=<not-yet-pulled-image> cargo test -p agent-executor docker_integration_pulls_a_missing_image_before_create
OPENINFRA_TEST_DOCKER_NETWORK_TOOLS_IMAGE=busybox:1.36 cargo test -p agent-executor docker_integration_isolates_workload_containers_from_each_other
OPENINFRA_TEST_DOCKER_IMAGE=<local-image> cargo test -p agent-executor docker_integration_veth_resolution_survives_the_isolated_network
```

## Workload Network Isolation

Every workload container is created with `HostConfig.NetworkMode` set to a dedicated
`openinfra-workloads` bridge network instead of joining Docker's implicit default bridge --
`BollardEngine::create` ensures this network exists (idempotently, creating it with
`com.docker.network.bridge.enable_icc=false` on first use) before every genuinely new container.
Two workload containers on this network -- which may belong to two unrelated tenants -- can each
still reach the outside world (an ordinary NAT'd bridge, not `internal: true`), but Docker refuses
to forward traffic *between* them, closing the cross-tenant reachability gap the default bridge
otherwise leaves open (issue #174).

This is orthogonal to ADR-010's WireGuard-attach path: that backend resolves a workload's veth by
matching its container PID's `eth0` `iflink` against a host-side interface (`bandwidth.rs`'s own
`resolve_veth_name`, also used by ADR-025's `tc` rate-limit enforcement) -- a mechanism that
operates on the container's network *namespace* directly and has no dependency on which Docker
bridge that namespace's `eth0` happens to be attached to.

`docker-socket-proxy` (`deployments/docker-compose.yml`) needs its `NETWORKS` allow-flag set for
the Agent to create/inspect this network through the proxy; `CONTAINERS`/`POST` alone are not
enough (each resource category is an independent allow-list in tecnativa's proxy).

### What a socket proxy has to allow

An operator who runs their own socket proxy allows the same calls:

| Flag | What the Agent does with it |
| --- | --- |
| `CONTAINERS`, `POST` | create, start, read, stop and remove workload containers; `POST` covers every call that changes something |
| `IMAGES` | pull, read and remove images |
| `NETWORKS` | create, read and remove the workload networks |
| `VOLUMES` | list, read, create and delete workload volumes |
| `INFO`, `VERSION`, `PING`, `EVENTS` | check the host, and notice a container that stops |

`VOLUMES` is what lets a tenant's data be deleted. Without it a stop still stops and removes the
container, but the Agent answers that the data is still on the host, and the stop is asked again until
the volumes are gone. The Agent also logs an error when it starts. The flag opens every `/volumes`
call, `prune` included, which the Agent does not use: tecnativa's proxy has no finer setting. A proxy
that has one only needs `GET /volumes`, `GET /volumes/{name}`, `POST /volumes/create` and
`DELETE /volumes/{name}`.

For `OPENINFRA_TEST_DOCKER_IMAGE` above: use an image whose *own default command* keeps running
(e.g. `registry.k8s.io/pause`) for `docker_integration_applies_mandatory_controls` and
`docker_integration_veth_resolution_survives_the_isolated_network`, which go through the real
`deploy()` path and therefore never override it. `docker_integration_isolates_workload_containers_
from_each_other` is different: it sets an explicit `Cmd` on two disposable probe containers via raw
bollard (not through `deploy()`), so it instead needs an image with BusyBox's `nc` applet, via its
own `OPENINFRA_TEST_DOCKER_NETWORK_TOOLS_IMAGE` var -- one image cannot satisfy both requirements at
once.

## Pause a provider

To take no new work, for example before maintenance or before leaving:

```bash
agent-cli pause    # withdraws the offer
agent-cli resume   # offers again
```

- With `chain_mode: off` there is nothing to resume to: the Agent offers nothing in that mode.
- Workloads already placed here run on until their lease ends. Wait for them before you stop the host.
- The pause outlives a restart of the Agent and a new `join`. Only `resume` ends it.
- Both commands work while the Agent runs, from the directory of its `config.yaml`. In Compose:
  `docker compose exec provider-agent openinfra-agent pause`.
- `pause` says when the finalized chain no longer carries the offer. If there was none, it looks again after a
  minute, for an offer that was being sent. If it fails to reach the chain, the pause is
  saved all the same, and an Agent running in `verify` or `pull` withdraws the offer by itself. In `off`, run it again.
- A lease can still be placed here in the moments before the withdrawal is final. It is served.
- While paused, the Control Plane's dashboard shows no free CPU, memory or storage for this provider.
- Withdrawing and offering again cost transaction fees.

## Disk floor and largest pull

An Agent refuses to start an image pull when the free space of Docker's root folder would fall under a floor.
A pull needs the floor plus the largest pull the provider allows. Two settings control both:

- `OPENINFRA_AGENT_DISK_FLOOR` (bytes): the free space the disk keeps. Unset, the default is the larger of 10 GiB
  and 10% of the disk. A value under 2 GiB is raised to 2 GiB.
- `OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES` (bytes): the most one image pull may move. Unset, the default is 10 GiB.

Example for a 40 GB disk: the default floor (10 GiB) and largest pull (10 GiB) need 20 GiB free, so pulls stop
once about half the disk is used. Set `OPENINFRA_AGENT_DISK_FLOOR=4294967296` (4 GiB) and
`OPENINFRA_AGENT_MAX_IMAGE_PULL_BYTES=5368709120` (5 GiB), and a pull needs 9 GiB free.

The Agent must see Docker's root folder to check the disk. In Compose the provider container mounts only its own
state folder, so the check is skipped there, and the Agent logs one warning the first time a pull is asked for.
A pull is then bounded by time only.
