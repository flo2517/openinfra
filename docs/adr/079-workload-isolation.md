# ADR-079: Default isolation of workloads from the provider

## Status

Accepted by the repository owner (2026-12-21): a default network policy and a required disk quota,
with the quota waivable for development only. Extends [ADR-006](006-docker-runtime.md). The
mechanisms below are this ADR's.

Implementation: §1 to §3 are one change, §4 and §5 the next, §6 a third.

## Context

A workload is a tenant's code on a provider's machine. It needs the internet. It has no use for the
provider's host, local network or cloud platform services, and no claim on more disk than it was
given. ADR-006 asks the Agent for least privilege and resource limits without saying either.

## Decision

### 1. Network policy

Workload containers sit on one dedicated bridge, `openinfra-isolated`, with a fixed host interface
name (`oinfra0`), no IPv6 and no inter-container communication. An nftables table keyed on that
interface name applies, to IPv4 and IPv6:

- **To the host:** every new connection is refused, whatever address of the host it targets.
- **Beyond the host:** new connections to non-public ranges are refused: private, carrier-grade NAT,
  link-local (cloud metadata), unique local, multicast, reserved and documentation ranges, plus
  `168.63.129.16`. It is the list the Agent already applies to tenant-named mailbox addresses.
- **Allowed:** everything else, which is the internet; replies to connections opened from outside;
  port 53 of the host's own resolvers; and the ranges the operator opens
  (`network-policy apply --allow CIDR` or `OPENINFRA_WORKLOAD_ALLOW`), for the host and beyond it.

A drop in any nftables base chain is final, so the table works beside Docker's own rules with either
firewall backend, and does not depend on which containers exist.

### 2. Who loads it, and who checks it

`openinfra-agent network-policy apply` loads the table. It needs `CAP_NET_ADMIN` in the Docker
host's network namespace. The Agent does not: the Compose stack runs a separate one-purpose service
on the host network that reloads the table every 10 seconds, and an operator who runs the Agent
natively runs the same command as root (with `--watch`, under their service manager).

### 3. No policy, no workload

Before it creates or starts a workload, the Agent runs a probe container on the workload bridge. The
policy refuses two canaries with "unreachable": `192.0.2.1` beyond the host and TCP port 9 on the
host. Any other answer (connected, refused, timed out, no route) fails the deploy. `agent-cli
doctor` runs the same probe. There is no setting that turns this off.

The engine asks again at each start, on the network the container is on, and starts nothing on any
other network.

The probe shows the table is loaded in the place that matters. It does not read every rule: an
operator with root on their own host can change them.

### 4. Disk quota

Each workload container gets a size limit on its writable layer (`executor.max_container_disk_mb`),
each volume the Agent creates one (`executor.max_volume_disk_mb`), including the anonymous volumes
an image declares, and container logs are capped in size and number. The three files Docker mounts
from its own data directory (`/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`), where no limit
applies, are read-only in the container.

What a workload wrote is not destroyed while its lease runs. A container that never started and
fails is removed with its volumes, which are empty. One that ran, or may have, and fails to start
again is left stopped and kept with them: it keeps the workload's slot and its size limits, a retry
starts it again where the deploy is accepted, and a stop or the lease's end removes it. A container
whose security rules cannot be installed is stopped and kept like any other; one that cannot be
stopped is removed, and its volumes stay. If the removal fails too, the container stays up without
those rules until a later pass stops it: the Agent keeps the workload failed, across its own
restarts, and retries on each heartbeat. In doubt it is kept: a container runs under an init
process, so one whose program is missing counts as started. A container removed by someone else
leaves its volumes behind: the Agent labels the ones it makes, keeps them while the lease runs, and
removes them when the workload is stopped or its lease ends. A retry creates a new container and
does not give it those volumes. A named volume is never removed this way. A workload whose container
is gone keeps no tenant network, which holds no data, and a failed one gives its slot back. That is
also how an operator frees the slot of a workload the Agent still keeps: remove the container with
Docker. Its volumes stay until the stop or the lease's end. A stop that failed is retried by the
Agent, across its own restarts, until it completes.

On the tenant-signed path a confirmed lease is not deployed again, and a mailbox drops its spec
(ADR-045 §4). The Agent starts the kept container of a failed workload itself instead, while the
finalized lease is confirmed and running and matches the workload's own record of the verified
deploy: the same commitment and the same tenant. It goes through the checks of a first start, passes
the same escrow check as a first start (ADR-029), sends no second confirmation, and waits longer
after each attempt, up to an hour. Once it has run for ten minutes, the waits start again from the
shortest. A stop is final: it erases that record of the commitment before
anything else, so a container whose removal fails is not started again. A workload with secrets has
no such record, since they cannot be written again without the spec: it stays stopped, with its
data, until the stop or the lease's end. A workload deployed before commitments were recorded is not
restarted either. A container that exited with status 0 since the host booted is taken as finished,
so a job that finished before a reboot runs again after it. Rules that were never installed for a
start, because the Agent stopped in between, are installed when it returns as on a first start: if
that fails, the workload is stopped and marked failed (ADR-035 §3 covers the reapplication of rules
already installed). A workload that keeps failing keeps its data: on a paid lease, the Agent closes
the escrow of a failed workload only after the lease ended, by its term or by the tenant's stop
(ADR-029 Amendment 1). A dispute of the lease does not end it: a workload that ran is stopped for
good and keeps its data in the same way (ADR-044 Amendment 6). It first marks the workload closed, which no restart undoes, and removes its
container and data only once the closing is final on chain. If the closing fails, the data stays
until the stop or the lease's end.
A closing the Agent gave up on is still watched: if the escrow closes by another path, the container
and data are removed then.

A function container (ADR-061) has a read-only root, and a function image that declares a volume is
refused. Every container, a probe included, is created through one check in the Agent: a network the
policy covers, and either a read-only root or a size limit (the development waiver aside).

Docker accepts a size option on setups that do not enforce it, so the Agent checks by writing past a
limit in a probe container and refuses deploys if the write succeeds.

| Docker storage | Container layer | Volumes |
|---|---|---|
| `overlay2` on XFS mounted with `pquota` | enforced | enforced |
| `btrfs` or `zfs` storage driver | enforced | not enforced, so refused |
| `overlay2` on ext4 (the usual default, WSL included) | refused by Docker | not enforced |
| containerd image store (default of new Docker Engine 29 installs), on ext4 or XFS | silently ignored (seen on 29.9.3, XFS with `pquota` included) | does not matter: the host is refused |

Both must be enforced, so the supported setup is the first one. On WSL it means Docker Engine inside the distribution with its
data directory on an XFS volume. Docker Desktop manages its own disk and is not supported.

### 5. Development waiver

Contributors and CI mostly have ext4. `executor.allow_unenforced_disk_quota_dev` (default `false`)
lets such a host run workloads. The Agent honours it only while every configured Control Plane
endpoint is a loopback or private address, and warns at start. A provider joining a public
deployment therefore needs the quota. This is a guard against mistakes, not against an operator, who
runs the binary and can change it.

The Compose development stack sets the waiver, and so do the E2E suites. A host that can enforce a
quota still gets one: the waiver only matters when the probe fails.

What a workload can write is bounded by its container limit, plus one volume limit per volume it
mounts (an image may declare at most 4), plus its capped logs.

Not bounded by this decision: the number of files (the limits count blocks, so one workload can
still use up the file system's inodes), the number of named volumes a request mounts, and the size
of pulled images.

### 6. A tenant's own workloads

With `executor.tenant_networks` (`OPENINFRA_AGENT_TENANT_NETWORKS`, default `false`), the workloads
of one tenant on one provider sit on a network of their own and reach each other on it, by address or
as `openinfra-<workload_id>`. Nobody else reaches them there, and §1 applies to them unchanged.

**Who the tenant is.** The `consumer` of the lease read at a finalized block, for a spec delivered to
the Agent ([ADR-045](045-tenant-identity-and-spec-delivery.md)) whose hash is the lease's
commitment: the account that signed that commitment. No request field names a tenant, and a lease the
Control Plane pushes never has one, because the account on such a lease is the Control Plane's own.
A workload without a verified tenant stays on the shared network of §1.

**One tenant is one account, not one person.** The chain does not say who is behind an account: a
service that commits specs for its customers under its own account would put them all on one network.
The operator lists such accounts in `executor.tenant_network_denied_accounts`
(`OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS`, 32-byte hex, comma-separated); their workloads
stay on the shared network. The list applies to workloads deployed after it is set; a container
that would have to be started again on a tenant network its account no longer gets is refused. One
already running keeps its network until the operator stops it; the Agent names it in its log at
start. The Agent knows no
Control Plane account on chain, so it adds none by itself: with tenant networks on, the list must be
written, or the Agent does not start. It is meant to hold the Control Plane's account. An explicitly
empty list (`[]`, or `none` in the variable) is accepted with a warning. Nothing may be granted on "same tenant"
alone: a service on such a network still authenticates its callers.

**The networks.** One Docker bridge per tenant, labelled with the account, IPv6 disabled, on one of
16 interface names (`oinfra1` to `oinfra16`). The nftables table covers every `oinfra*` interface:
traffic stays on its own bridge, and nothing crosses from one workload bridge to another, whatever
ranges the operator opened. The probe of §3 runs on the tenant's network itself. The network is
created with the tenant's first workload and removed with the last, also after an Agent restart.

**When there is no room.** If all 16 names are taken, or Docker has no address range left, the deploy
fails. It is not moved to the shared network, where the tenant's application would not work.

## Consequences

- **Upgrade:** the policy must be loaded and the disk set up before the next deploy. The volume limit applies to volumes
  created from then on.
- A failed workload's container is removed, and its logs with it.
- Containers created before the change stay on the old `openinfra-workloads` network until they end,
  and are not started again.
- A workload that needs a private address needs the operator to open it.
- A workload cannot reach a port another workload publishes through the provider's private
  addresses. §6 connects a tenant's workloads on one provider only; between providers it stays the
  job of the overlay ([ADR-065](065-p2p-wireguard-mesh.md)): its interface lives in the workload's
  namespace and its encrypted traffic leaves from the host, so this policy does not apply to it.
- After a firewall flush, running workloads are unfiltered until the next reload.
- **Scope:** container workloads. The VM backend stays disabled by default and gets the same policy
  on its tap interfaces before that changes: until then the Agent does not start with it enabled
  outside a local development deployment. Rootless Docker is not tried.

## Alternatives

- **A tenant named in the request.** It would only be a claim by whoever sends it.
- **Rules installed by the Agent itself.** Needs the host network namespace and `CAP_NET_ADMIN` in
  the process that faces the network.
- **Docker `internal` networks.** They remove internet access too.
- **Rules inside each workload's namespace.** Leaves a window at start and needs a privileged helper
  per workload.

## Amendment 1: VM addresses and isolation (Accepted)

Status: Accepted, decided by the coordinator under the owner's delegation for technical ADRs, after the security read.

Virtual machines (ADR-033) get network access too, so they follow the same isolation as containers,
with their own addressing.

1. **Subnet.** The operator sets `OPENINFRA_AGENT_VM_SUBNET` to one IPv4 network, for example
   `10.200.0.0/24`. There is no default: the VM backend refuses to start without it. The prefix is
   `/16` to `/28`, the network address must be given, and the subnet must hold one `/30` per VM slot
   the Agent may run (`max_vm_workloads`). A subnet that overlaps a network the host already has
   (its interfaces, its containers' bridges included) is refused at start.
2. **Per VM.** Each VM takes the `/30` of its slot. Its tap is its own, with no bridge, so guests share
   no network segment. The Agent's end of the pair is the guest's gateway, and the guest's end is its
   address.
3. **Firewall.** The same isolation rules containers have apply to each tap: no connection to the
   host or to its private, link-local (cloud metadata), reserved or documentation ranges, and no
   connection to another guest. The rules also check the source: a tap may only send from its own
   guest address (anti-spoofing). The rules are loaded before the VM starts. If they cannot be
   loaded, the VM does not start.
   The policy also refuses IP traffic sent by the VMMs' uids: the output chain, built from the same
   `OPENINFRA_AGENT_VM_ID_RANGE`, refuses `meta skuid` in that range (VH16). The table is loaded by
   `network-policy apply` with that variable set; without it there is no such rule. The Agent refuses to start with the VM backend on unless the loaded table holds its own range's rule (VH23).
4. **Tests.** CI checks that a guest cannot reach the host's own services or a second guest.
5. **Taps.** A VM's tap takes the container bridge prefix (`oinfra` plus eight hex digits), so the
   shared isolation table (section 1) already applies to it.
6. **Folders (VH2, VH9).** Each VM has its own folder under `/var/lib/openinfra-vm`, outside the
   Agent's state directory (`.openinfra-state`, root-only). The folder holds the VM's socket, copy,
   seed and guard file. It is named by the VM's tap name, not its workload id, because a Unix
   socket path is limited to 108 bytes. It is mode 0700 and owned by the VM's own uid (item 10), and
   the file handover is by descriptor. The slot record sits in the sockets root, which no VMM can write. A
   folder under the state directory is refused.
7. **Confinement (VH9).** The VMM runs under Landlock: `--landlock --landlock-rules` grants read and
   write only on its own folder, and read only on its firmware. `/dev/kvm` and `/dev/net/tun` are
   read and write. The Agent refuses the VM backend unless the binary lists `--landlock` and the
   kernel's LSM list includes `landlock`. There is no unconfined fallback. Landlock is the second
   layer: it does not restrict `connect()` to a pathname unix socket, so item 10 is what stops a VMM
   from reaching another VM's socket.
8. **Files (VH10).** The copy, the seed and the folder are created without following a link, and
   their owner and mode are set through the open descriptor, never by path. The API socket is mode
   0600. The VMM listens on a socket the Agent has made owner-only; passing the socket as a
   descriptor (`--api-socket fd=N`, which cloud-hypervisor v55 accepts) is a later hardening, not
   part of this amendment.
10. **Per-VM ids.** Every slot runs as its own numeric uid and gid, which are START+slot from a range
    the operator reserves: `OPENINFRA_AGENT_VM_ID_RANGE=START-END`. There is no default. The Agent
    refuses to start the VM backend when the range starts below 1000, includes the nobody ids, holds
    fewer ids than the slots, or overlaps a user, a group, or a subordinate range in `/etc/passwd`,
    `/etc/group`, `/etc/subuid` or `/etc/subgid`. A uid is used again only after its VMM is dead and its
    folder is gone; the slot record is removed last, so the slot is not reused before then. Because
    no two VMs share a uid, one VMM cannot signal, read, or connect to another, even though every
    VMM is started by the root Agent.
    The uid is exclusive to its slot, so every process running as it is that slot's VM: a remove stops
    them all before the slot is freed, and a process that will not stop keeps the slot record (VH12).
    A VM key is a hash of the workload name, so the slot record also names its workload, and a key held
    by another name is refused (VH13). A create that finds an old record of its own name stops every
    process of that uid first, and so does a failed create, before its tap and slot are released (VH12). A stop or a remove without a recorded handle removes a VM only when the name recorded for its key is this workload's (VH19). A restarted Agent removes a VM of a record without a handle by the name rule too, so an orphan VMM does not
   run past its lease. A shutdown that fails for a VM whose data stays kills its VMM and keeps its folder, slot and tap. A recovery that cannot remove one orphan VM logs it, leaves it Stopping and goes on with the other records (VH22).
   run past its lease. A shutdown that fails for a VM whose data stays kills its VMM and keeps its folder, slot and tap. The same name rule applies to a recorded handle (VH21): a key whose name file holds another name is left alone, and a name file that cannot be read is an error, not an empty answer. A recorded handle whose key holds another name is dropped before any shutdown, on stop, retire, keep-data stop, and recovery (VH24). A repeated deploy and a status read treat such a handle as no VM, so a lease is never confirmed for another workload's VM (VH25). Whenever a handle is dropped or a new one is recorded, the record's rate limit flag is cleared, so the new VM is limited (VH26). After an Agent restart a running VM's limit is set again, and its tap is found by its name, which is its key (VH27). A stop an Agent restart interrupted stays a stop, and each lease pass finishes it, as for containers (VH28). A remove whose slot record is gone while its name stays is an error (low), unless its folder is gone too, when the teardown stopped after the slot and the name goes now (VH31). A record whose handle cannot be checked at recovery keeps its VM: a running or starting one is Lost until its lease ends, and nothing is stopped (VH29). A repeated deploy of a record being stopped is refused (VH30). Creation refuses a name or slot record it cannot read, and does not treat it as absent. Slot and name records are synced when written (VH31).
11. **Capabilities.** The VMM is started with no capability at all (`--inh-caps=-all`,
    `--bounding-set=-all`) and with `no_new_privs`. Its tap is owned by its uid, so it opens the tap
    without `CAP_NET_ADMIN`. Its access to `/dev/kvm` is the `kvm` group.
12. **Proof.** On the boot-proof runner: (a) a Landlock probe, run confined and unconfined, shows the
    rules refuse a write to the firmware and any open of another VM's copy, seed or folder, and the
    same attempts succeed without Landlock; (b) a uid probe shows that with distinct uids a VM cannot
    connect to, read from, or signal another VM, with or without Landlock, and that all three work when
    the uids are shared.
9. **Start, stop and restart.** The guard is loaded before the VMM starts; a failed load, or any later failed
   step, removes what was done. A restarted Agent does not refuse its own VM taps as an overlap: a tap
   that lies inside the VM subnet and carries a VM key is the Agent's own (VH12). Removing a VM does not
   depend on the Agent's memory of it. The VMM may be one an earlier Agent started, so the remove kills
   every process running as the slot's uid, waits until none is left, and only then frees the slot.
   If one will not go, the slot record is kept (VH12). The tap is detached by its name, which is the VM
   key, whether or not this Agent holds its map entry (VH12).
   A VM key is 32 bits of a hash, so two workload names can share one. The name is recorded beside the
   slot, and a create whose key holds another name is refused; the live VM's records are not touched
   (VH13). Every request to a VMM has a time limit. A VMM that does not answer, or answers an error to
   vm.delete, is killed anyway, and the remove completes (VH14). The stop path still asks the VMM to shut
   down first, so a graceful stop stays graceful. A stop goes on to the remove when the VMM does not
   answer or refuses the shutdown (VH14). Remove deletes the guard tables, the seed, the guard file, the serial
   log, the copy, the API socket and its lock (cloud-hypervisor writes `<socket>.lock`, which a killed
   VMM does not remove), the slot record and the folder. A folder that still holds a file keeps its
   slot record, so the uid is not reused.
13. **VM config on the command line (cloud-hypervisor v55).** The VMM is started with its CPU, memory,
    disk, seed, network, serial and firmware settings as command-line arguments. The Agent sends no
    `vm.create`: v55 creates the VM at start-up from the command line, and a later `vm.create` is refused
    with "VM is already created". The Agent then sends `vm.boot` only when the VM is not running. The
    firmware is `OPENINFRA_AGENT_VM_FIRMWARE`, a file the Agent checks at start; v55 requires `--firmware`
    or `--kernel` on the command line. The API is served under `/api/v1/`. The serial output goes to
    `api.serial.log` in the VM's folder only when the operator sets `OPENINFRA_AGENT_VM_SERIAL_LOG=1`
    (VH11): the file has no size limit, so it is a debug setting, not the default. Otherwise the serial
    console is discarded. The handle the Agent hands out for a VM is its VM key, never a host path, so the
    workload id has the same form as every other id (WK10).
14. **Agent-path proof.** On the boot-proof runner, the Agent itself deploys a guest image (cloud-init on,
    an HTTP server on port 8080 and an isolation probe). The proof checks that the guest answers HTTP,
    that stop leaves nothing behind (no VMM, tap, guard table, folder or slot record), that a second start
    reuses the freed slot and answers again, and that the isolation probe reports the host's port 9099
    blocked and no other guest reachable on port 8080. The image copy must keep cloud-init on: a base
    image with cloud-init disabled gives a guest with no address.
    The `--api-socket` option of cloud-hypervisor takes `path=` or `fd=`; this amendment uses `path=`
    (item 8).

## Amendment 2: where the VM rule lives (Accepted 2026-12-25 by the repository owner)

Status: Accepted on 2026-12-25 by the repository owner. The network watcher runs permanently at each VM provider.

The protection of Amendment 1 is unchanged; only the table's name and place change. The VMMs' output
rule is no longer in the shared table. Each Agent's range has its own table, `inet openinfra_vm_<first>_<last>`,
which the Agent loads at its start and keeps while it runs. The shared table keeps the forward and input
chains that protect guests, and the watcher loads it. A VM start and the regular check need both. An
older shared-table rule is kept until the table of its own range is loaded. A range's table is removed only
when VMs are off and no process runs under that range.

A VM host needs `network-policy apply --watch` as a permanent service that restarts. With the rules erased,
running VMs are shut down and their disks are kept; a VM start is refused with a message that names the
missing table, and the start is retried.

## Amendment 3: stop the workloads when isolation is gone (Accepted)

Section 2 says the Agent never loads the policy, and it has no privilege to. While a workload runs, the
Agent therefore needs another way to act on a policy that is no longer in place.

The Agent now probes default isolation every 60 seconds while a container workload runs (section 3's
probe), and every 20 seconds after a proof that the policy is gone. After three proofs in a row it stops
the running workloads that it can start again. A proof is one answer only: the host itself accepted or
refused the probe on its port 9, which the policy never lets it do. A probe that times out, is killed or
cannot run, and a silence that may be another firewall's, are errors in the log and count neither way: a
loaded machine, or a Docker that restarts, stops nothing. A check that holds starts the count again. The policy's service loads it
every 10 seconds, in one transaction, so it has at least four chances before anything stops. On a host
whose own firewall drops the probe in silence, a lost policy is only reported.

The lease, the container, its data and its secrets stay. To start the workloads again, the operator loads
the policy (`network-policy apply --watch`): every start asks for it first, and the pull watcher then starts
each kept container again on its own, with growing waits between tries. Only what can start again this way
is stopped: a workload that was not delivered by a verified spec, and a managed database, keep running and
are reported at each check. VMs keep the check of Amendment 2. The Agent never changes the rules itself.

Tests: three proofs in a row stop, two then a check that holds do not, and anything but the host's own
answer never does; the probe's script, for each answer; a stopped workload is refused while the policy is
gone and starts again, with its container, once it is back.
