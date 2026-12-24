# The mesh on two real machines

`tests/two-host/k8.sh` runs the K8 rows of the mesh suite (`tests/e2e/suites/99-mesh.sh`, ADR-065)
across two machines. Run it on host A; it drives host B over ssh. There is no Control Plane and no
database: host A runs a development chain node, one mailbox and provider A, host B runs provider B.
Each provider is the Agent and its mesh helper, started as processes.

Rows run: 1 to 7, 9 and 12 (`--rows k8` stops after row 3, the kill test's K8 row). Rows 8 (a lease
that ends), 10 (a mailbox that lies) and 11 (a private address) stay in suite 99.

It does not test NAT traversal: there is none (ADR-065 §7). Both machines are assumed to reach each
other on their mesh ports.

## The two machines

Use two machines that do nothing else during the test. The script refuses to start if it finds
`openinfra-` containers, but it cannot tell whether anything else on them matters.

Both need:

- Linux with WireGuard in the kernel, and a default route;
- Docker, usable by the account the script runs as, with access to Docker Hub;
- `ip`, `wg` (wireguard-tools), `nft`, `iptables`, `ss`;
- root, or `sudo` without a password;
- the same CPU architecture.

Host A also needs:

- this repository, with what builds it: Rust, Go, clang/libclang and protobuf-compiler, and tens of
  GB of free disk for the builds;
- `curl`, `openssl`, `xxd`, `python3`, `tcpdump`;
- an ssh key that logs in to host B without a prompt.

Host B needs a distribution at least as recent as host A's: the binaries are copied from A.

## Ports

| On host | Port | From | What |
|---|---|---|---|
| A | 30333/tcp | B | the chain node's peer-to-peer port |
| A | 28099/tcp | B | the mailbox |
| A | 51900-51919/udp | B | provider A's mesh tunnels |
| B | 51920-51939/udp | A | provider B's mesh tunnels |

The node's RPC (9944) and the Agents' gRPC (50131) listen on loopback only. Host A must also be
able to reach `<A>` itself (true when the address is on its interface, as on most rented servers).

**These ports are for the other machine only.** This is a development chain: its block producer
signs with the public `//Alice` key, so whoever reaches port 30333 can take part in it, and the
mailbox is a test one over plain http (what it holds is sealed to its recipient). While it runs,
the script drops whatever reaches ports 30333 and 28099 of host A from anywhere but `<B>` and host
A itself (an nftables table, `openinfra_two_host`, that `down` removes). `<B>` must therefore be
the address host A sees host B come from. A firewall that already refuses incoming traffic still
has to let host B in, for example with `ufw` on host A (and the matching UDP rule on host B):

```bash
sudo ufw allow from <B> to any port 30333 proto tcp
sudo ufw allow from <B> to any port 28099 proto tcp
sudo ufw allow from <B> to any port 51900:51919 proto udp
```

## Commands

On host A, from the repository:

```bash
tests/two-host/k8.sh build
tests/two-host/k8.sh check --peer user@B --a-address <A> --b-address <B>
tests/two-host/k8.sh run   --peer user@B --a-address <A> --b-address <B> --rows k8
tests/two-host/k8.sh run   --peer user@B --a-address <A> --b-address <B>
```

`<A>` and `<B>` are IP addresses, each as the other machine reaches it. On a LAN or a VPN (private
addresses) add `--private`: it turns on the development switches that let the Agents accept them.
The run on public addresses, without `--private`, is the one that counts.

`build` puts the binaries in `/var/tmp/openinfra-two-host-bin` (`TWO_HOST_BIN`). `check` changes
nothing. `run` checks again, sets up both machines, runs the rows and removes everything it made.
Build again after updating the repository: part of the setup runs from the source tree, and the
chain it talks to is the built one.
A whole run takes about 20 minutes once the binaries are built.
The Agents run with `OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV`, so a disk without quota
support is accepted: the only workloads are the test's own web servers.

## Expected results

Each row prints `PASS`, and the run ends with `PASSED`:

| Row | What must happen |
|---|---|
| 1 | no workload has a mesh interface before a network exists |
| 2 | A and B fetch each other's content over the overlay (`10.254.0.x`); neither text is seen in clear on host A; without the tunnel B does not reach A's container |
| 3 | a workload in no network, and another tenant's, get nothing |
| 4 | a restarted Agent brings back the same tunnel |
| 5 | with B's mesh ports dropped, A reports B `unreachable`; once restored, `connected` |
| 6 | B's Agent stopped and its lease removed: A drops it within 25 s, B's helper removes its interface |
| 7 | a member that leaves is cut off within 25 s |
| 9 | mesh off on A: no interface, no traffic |
| 12 | chain node stopped: every peer is dropped within 150 s |

On failure the script stops at the row, saves the logs of both machines in `two-host-logs-<date>/`
(logs only, no keys) and removes everything. Add `--keep` to leave it running and look:

```bash
cd /var/tmp/openinfra-two-host/agent && ../bin/agent-cli status    # on either machine
```

## Undoing everything

```bash
tests/two-host/k8.sh down --peer user@B
```

It stops the processes the run started, removes its workload containers and the Agent's
`openinfra-isolated` network, the helpers' `/run/openinfra-two-host`, the `openinfra_isolation`
nftables table if the run created it, the table `openinfra_two_host`, the firewall rule of row 5 and `/var/tmp/openinfra-two-host`
on both machines.

What stays, to remove by hand if wanted: the Docker images it pulled, the binaries in
`/var/tmp/openinfra-two-host-bin`, the logs directory, the firewall rules and packages you added
yourself (`sudo ufw delete allow ...`), and the development keys that
`deployments/scripts/generate-dev-certs.sh` wrote under `deployments/local` on host A, as for a
development stack (`git clean -ndX deployments/local` lists them; `-fdX` removes them).

If host A is lost and only host B is left, on B:

```bash
sudo pkill -f /var/tmp/openinfra-two-host/bin/   # the Agent and the helper
docker ps -a --filter name=openinfra-            # then: docker rm -f -v <ids>
docker network rm openinfra-isolated
sudo nft delete table inet openinfra_isolation
sudo iptables -D INPUT -p udp --dport 51900:51939 -m comment --comment openinfra-two-host -j DROP
sudo rm -rf /run/openinfra-two-host /var/tmp/openinfra-two-host
```

## How it has been tried

The script was run between two isolated network namespaces on one machine, with `wireguard-go`
because that machine has no WireGuard module (`TWO_HOST_USERSPACE_WG=1`, with a helper built for
it): every row passed, in 19 minutes, and nothing was left behind. Kernel WireGuard is covered by suite 99 in CI. **It has not yet run between two real
machines.**
