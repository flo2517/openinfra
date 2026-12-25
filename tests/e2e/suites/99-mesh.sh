#!/usr/bin/env bash
# Suite 99: ADR-065, the kill test's K8 -- two workloads of one tenant network,
# on two providers, reach each other with the Control Plane STOPPED. Two
# disposable pull-mode Agents (two zones of this run), each with a Docker engine
# and a network namespace of its own, tenant-signed workloads, membership by the
# tenant's own transactions (tenantctl mesh), and the real openinfra-mesh-helper
# with kernel WireGuard.
#
# First passed with kernel WireGuard in CI run 51451725613 (2026-12-23): all 12
# rows, 2522 s. Rollback's other half (ADR-065 §9, the Control Plane's overlay
# stays usable) is not a row here: TestOverlayStaysUsableBesideTheMesh and the
# agent-mesh test turning_the_mesh_off_removes_only_what_the_mesh_made cover it.
# Acceptance criteria: notes/k8-acceptance-2026-12-23.md (C1 to C13).
#
# E2E_MESH_ROWS=k8 stops after row 3: the kill test's K8 row in suite 90.
#
# Bounds, written before any run:
#   REVOKE_BOUND   = 25 s from a finalized leave to the peer being gone
#                    (10 s between passes, then ADR-065 §6's 10 s, and margin)
#   UNREACHABLE    = 210 s from a cut path to "unreachable" (3 minutes, §6)
#   SILENT_HELPER  = 150 s from an Agent stopping to its interface being gone
#                    (the helper's 120 s, its 15 s check, and margin)
#   STALE          = 150 s from the chain stopping to no peer left
#                    (20 blocks of 3 s, 10 s between passes, and margin)
#   REFUSED        = 40 s during which a served record must change nothing
#                    (four passes; each row first checks that it was served)
#
# Rows:
#   1  before the network, no workload has a mesh interface               (C2)
#   2  A and B fetch each other's nonce over the overlay; the nonce never
#      leaves A's machine in clear; A's container address leads nowhere
#      from B's machine; the Control Plane is stopped                     (C1)
#   3  a workload in no network and another tenant's get nothing      (C2, C8)
#   4  B's Agent restarts: the same tunnel comes back, no other one       (C11)
#   5  a cut tunnel carries nothing and is reported unreachable           (C7)
#   6  a removed machine does not stay connected: B's Agent is stopped, B
#      leaves, A drops it, and B's helper removes B's interface       (C3, C5)
#   7  a member of a live Agent leaves and is cut off                 (C3, C5)
#   8  a lease that ends while connected is cut off                       (C4)
#   9  mesh off on A: no interface, no traffic                            (C13)
#  10  a mailbox that lies serves A records signed with B's key: one under a
#      WireGuard key the chain does not show and an expired one give no peer;
#      after a newer one is taken, an older one changes nothing          (C6, C9)
#  11  a record naming a private address is refused, the same one with a
#      public address is taken                                            (C12)
#  12  the chain stops: every peer is dropped. Last, the node stays down   (C10)
#
# The two machines are containers on one host (below): their only common
# network is an isolated link with an address range the Agent takes as public,
# so no row uses OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV. The Agents themselves run
# as processes on the host, each pointed at its machine's Docker engine.
#
# The machines and the helpers in them are privileged containers, so outside
# GitHub Actions the suite refuses to start unless E2E_MESH_PRIVILEGED=1 asks.
#
# Prerequisites (failing by name, never skipped):
#   - the full stack (make dev-up), with a runtime that has pallet-mesh and
#     on-chain scheduling enabled; a fresh chain (see suite 70's header);
#   - a kernel with WireGuard, and a Docker engine that runs privileged
#     containers and whose Unix sockets the host reaches;
#   - nothing is installed on the host: each machine is a docker:dind container
#     and the helper runs inside it, sharing its network and PID namespaces and
#     holding its Docker socket, as on a provider. UDP ports 51900-51939 are the
#     machines' own. The helper image needs iptables, nft and tcpdump.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Before anything is built or started: never by surprise on somebody's machine.
if [[ "${GITHUB_ACTIONS:-}" != "true" && "${E2E_MESH_PRIVILEGED:-}" != "1" ]]; then
  fail "this suite starts two privileged containers, each running its own Docker engine; set E2E_MESH_PRIVILEGED=1 to allow it on this machine"
fi

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
# A page server that runs without privileges, as a workload must.
image_tag="docker.io/nginxinc/nginx-unprivileged:alpine"
docker pull -q "$image_tag" >/dev/null || fail "cannot pull $image_tag"
image="$(docker inspect --format='{{index .RepoDigests 0}}' "$image_tag")"
# The Agent's isolation probe (ADR-079): the default of executor.isolation_probe_image.
# The pattern must not spell an image name before the digest mark: agent-executor
# checks that every such reference in these files is one it accepts.
probe_image="$(sed -n '/fn default_isolation_probe_image/,/^}/s/.*"\([a-z]*@sha256:[0-9a-f]*\)".*/\1/p' \
  "$repo_root/provider-agent/crates/agent-core/src/lib.rs")"
[[ -n "$probe_image" ]] || fail "cannot read the Agent's default isolation probe image"
machine_image="docker:28-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac"
REVOKE_BOUND=25
UNREACHABLE_BOUND=210
SILENT_HELPER_BOUND=150
STALE_BOUND=150
REFUSED_WAIT=40
network="e2e-k8"

# --- a time limit per step, and the logs kept ---------------------------------
# Each step below says how long it may take. Past that the suite stops, saying
# which step, and what the Agents, the machines and the mailbox logged is saved:
# a hang does not sit silently until the runner's own limit. The limits are well
# above what a step takes; run.sh's limit on the whole suite still applies.
log_dir="${E2E_LOG_DIR:-${TMPDIR:-/tmp}/openinfra-e2e-logs/$E2E_RUN_ID}"
declare -a machine=() agent_dirs=()
watchdog_pid=""
kill_tree() { # pid: it and everything below it
  local child
  for child in $(pgrep -P "$1" || true); do kill_tree "$child"; done
  kill -TERM "$1" 2>/dev/null || true
}
step_done() {
  [[ -n "$watchdog_pid" ]] || return 0
  kill_tree "$watchdog_pid"
  wait "$watchdog_pid" 2>/dev/null || true
  watchdog_pid=""
}
step() { # seconds name
  step_done
  log "step: $2 (at most ${1}s)"
  (
    sleep "$1"
    log "TIMEOUT: step '$2' is still running after ${1}s; stopping the suite"
    for child in $(pgrep -P $$ || true); do
      [[ "$child" == "$BASHPID" ]] || kill_tree "$child"
    done
    kill -TERM $$
  ) &
  watchdog_pid=$!
}
# Logs only, never a configuration or a key: the folder is published.
save_logs() {
  local n file
  mkdir -p "$log_dir" || return 0
  for file in "${mailbox_log:-}" "${fake_log:-}" "${test_dir:-/nonexistent}"/submit-*.out; do
    [[ -f "$file" ]] || continue
    n="$(basename "$file")"
    cp "$file" "$log_dir/99-${n%.*}.log" || true
  done
  for n in "${!agent_dirs[@]}"; do
    cp "${agent_dirs[$n]}/start.log" "$log_dir/99-agent-$n.log" 2>/dev/null || true
  done
  for n in "${!machine[@]}"; do
    timeout 30 docker logs --tail 200 "${machine[$n]}" >"$log_dir/99-machine-$n.log" 2>&1 || true
    timeout 30 docker -H "unix://$(docker_socket "$n")" logs --tail 200 "$helper" >"$log_dir/99-helper-$n.log" 2>&1 || true
  done
  log "logs saved in $log_dir"
}
on_exit() {
  # The watchdog's signal, or the runner's, may still arrive: finish the cleanup.
  trap '' TERM
  step_done
  save_logs
  run_cleanups
}
trap on_exit EXIT

if [[ -z "${E2E_BIN_DIR:-}" ]]; then
  E2E_BIN_DIR="$(mktemp -d)"
  export E2E_BIN_DIR
  register_cleanup "rm -rf \"$E2E_BIN_DIR\""
fi
step 1500 "the tools and the helper image"
log "building the mailbox and tenantctl"
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )
cargo build --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-chain --example mesh_record \
  || fail "the record tool did not build"
# The Docker read-back test is built here, inside the tools step's limit, so that its run below is only a run.
cargo test --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-executor --lib --no-run \
  || fail "the executor's tests did not build"
# The read-back test makes a container from alpine:3.20 on the runner's own Docker: pull it first (nothing else does).
timeout 300 docker pull -q alpine:3.20 >/dev/null || fail "cannot pull alpine:3.20 for the Docker read-back test"
forge="$repo_root/provider-agent/target/debug/examples/mesh_record"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# A restart needs the port again: wait for the process, not only signal it.
stop_agent() { # agent index
  local pid
  pid="$(cat "${agent_dirs[$1]}/agent.pid")"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

# --- two machines ------------------------------------------------------------
# Each provider is a machine of its own: a container with its own network
# namespace, PID namespace and Docker engine. The only network they share is the
# link below, and their container networks have different ranges with no route
# between them: what crosses from one workload to the other went through the
# tunnel. The link is --internal (it leads nowhere), with a range the Agent
# takes as public, so neither Agent needs OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV.
helper_image="openinfra-e2e-mesh-helper"
helper="openinfra-e2e-mesh-helper"
log "building the mesh helper image"
DOCKER_BUILDKIT=1 docker build -q -f "$repo_root/tests/e2e/fixtures/mesh-helper.Dockerfile" \
  -t "$helper_image" "$repo_root" >/dev/null || fail "the mesh helper image did not build"

step 900 "the two machines"
link_net="openinfra-e2e-link"
link_address() { echo "11.99.0.$((2 + $1))"; } # machine index
declare -a machine=(openinfra-e2e-machine-a openinfra-e2e-machine-b)
docker_socket() { echo "$test_dir/machine-$1/docker.sock"; }
mesh_socket() { echo "$test_dir/machine-$1/mesh/sock/mesh.sock"; }
dm() { # machine index, docker arguments: that machine's engine
  local m="$1"
  shift
  docker -H "unix://$(docker_socket "$m")" "$@"
}
docker rm -f -v "${machine[@]}" >/dev/null 2>&1 || true
docker network rm "$link_net" >/dev/null 2>&1 || true
docker network create --internal --subnet 11.99.0.0/24 "$link_net" >/dev/null || fail "cannot make the link"
register_cleanup "docker network rm $link_net >/dev/null 2>&1 || true"

# Each machine's engine is new and empty. The two images it needs are fetched once,
# from the first registry that gives them, and served to both engines on the
# host's bridge address: `docker load` would drop the digests they are asked by.
# Without it, a machine asks Docker Hub.
bridge_address="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
[[ -n "$bridge_address" ]] || fail "the default bridge has no gateway address"
image_mirror="$bridge_address:29502"
image_store="$test_dir/images"
# What the workflow already brought to this runner is not fetched again.
[[ ! -d "${RUNNER_TEMP:-/nonexistent}/shared-images" ]] || cp -r "$RUNNER_TEMP/shared-images" "$image_store"
python3 "$repo_root/tests/e2e/tools/image_store.py" fetch "$image_store" "$image" "$probe_image" \
  || log "the machines' images could not be fetched ahead: each machine asks Docker Hub"
mkdir -p "$image_store"
python3 "$repo_root/tests/e2e/tools/image_store.py" serve "$image_store" 29502 "$bridge_address" \
  >"$test_dir/image-mirror.log" 2>&1 &
register_cleanup "kill $! >/dev/null 2>&1 || true"
wait_until 15 1 "the machines' image mirror" curl -fsS -o /dev/null "http://$image_mirror/v2/" \
  || log "the image mirror did not answer: each machine asks Docker Hub"

start_machine() { # index
  local m="$1" dir="$test_dir/machine-$1" name="${machine[$1]}"
  mkdir -p "$dir/cap"
  register_cleanup "docker rm -f -v $name >/dev/null 2>&1 || true"
  # What root made in the shared directory is removed by root, before the machine goes.
  register_cleanup "docker exec $name sh -c 'rm -rf /e2e/mesh /e2e/cap/* /e2e/docker.sock' >/dev/null 2>&1 || true"
  docker run -d --privileged --name "$name" -e DOCKER_TLS_CERTDIR= -v "$dir:/e2e" "$machine_image" \
    dockerd --host=unix:///e2e/docker.sock --default-address-pool "base=172.$((28 + m)).0.0/16,size=24" \
    --registry-mirror "http://$image_mirror" \
    >/dev/null || fail "machine $m did not start"
  wait_until 60 1 "machine $m's Docker socket" docker exec "$name" test -S /e2e/docker.sock \
    || { docker logs "$name" 2>&1 | tail -20 >&2; fail "machine $m has no Docker engine"; }
  docker exec "$name" chmod 666 /e2e/docker.sock
  wait_until 60 1 "machine $m's Docker engine" dm "$m" info \
    || { docker logs "$name" 2>&1 | tail -20 >&2; fail "machine $m's Docker engine never answered"; }
  # What it needs, while it can still reach a registry.
  docker save "$helper_image" | dm "$m" load -q >/dev/null || fail "machine $m did not get the helper image"
  local wanted
  for wanted in "$image" "$probe_image"; do
    dm "$m" pull -q "$wanted" >/dev/null || fail "machine $m cannot pull $wanted"
  done
  # Then the link is its only way out.
  docker network connect --ip "$(link_address "$m")" "$link_net" "$name" || fail "machine $m is not on the link"
  docker network disconnect bridge "$name" || fail "machine $m keeps a second way out"
  # A default route, or the Agent's isolation probe has nothing to be refused on
  # (ADR-079). It leads out of the link, where nothing forwards.
  local iface
  iface="$(docker exec "$name" ip -o -4 addr show | awk -v a=" $(link_address "$m")/" 'index($0, a) {print $2}')"
  docker exec "$name" ip route replace default dev "$iface" || fail "machine $m has no route on the link"
  # The provider's isolation policy, in the machine's own network namespace.
  "$E2E_BIN_DIR/agent-cli" network-policy print |
    dm "$m" run --rm -i --network host --cap-add NET_ADMIN --entrypoint nft "$helper_image" -f - \
    || fail "machine $m refused the isolation policy"
  # The helper wants a socket directory that only root writes to, below another
  # one: a container makes that parent as root.
  dm "$m" run --rm --network none -v /e2e:/d --entrypoint mkdir "$helper_image" -m 0755 /d/mesh \
    || fail "cannot make the helper's directory on machine $m"
  dm "$m" run -d --name "$helper" --network host --pid host --cap-drop ALL \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add CHOWN \
    --security-opt apparmor=unconfined \
    -v /e2e/docker.sock:/var/run/docker.sock -v /e2e/mesh:/host-run \
    -e OPENINFRA_MESH_SOCKET=/host-run/sock/mesh.sock \
    -e OPENINFRA_MESH_AGENT_UID="$(id -u)" -e OPENINFRA_MESH_AGENT_GID="$(id -g)" \
    -e OPENINFRA_MESH_PORTS=51900-51939 \
    "$helper_image" >/dev/null || fail "the mesh helper did not start on machine $m"
  wait_until 20 1 "the helper's socket on machine $m" test -S "$(mesh_socket "$m")" \
    || { dm "$m" logs "$helper" >&2 || true; fail "no helper socket at $(mesh_socket "$m")"; }
  log "machine $m up, peers dial $(link_address "$m")"
}
for m in 0 1; do start_machine "$m"; done

# --- the stack's own providers stop: the suite's Agents are the candidates ----
step 600 "the stack's providers stop, the chain spec, the mailbox"
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  grep -qx "$svc" <<<"$("${compose[@]}" ps --status running --services 2>/dev/null)" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  svc_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://${svc}:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
  if [[ "$svc_provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    wait_until 120 5 "provider $svc's heartbeat TTL expires" heartbeat_ttl_expired "$svc_provider_id" \
      || fail "provider $svc's heartbeat never expired after stop"
  fi
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export failed"

mailbox_port=28099
mailbox_url="http://127.0.0.1:${mailbox_port}"
mailbox_log="$test_dir/mailbox.log"
# Any answer: on a used chain, lease 1 may be over and answer 410.
mailbox_answers() { curl -s -o /dev/null "$mailbox_url/envelopes/1"; }
mailbox_pid=""
start_mailbox() {
  "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --peer-records \
    >>"$mailbox_log" 2>&1 &
  mailbox_pid=$!
  register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
  wait_until 15 1 "the mailbox" mailbox_answers || fail "the mailbox never answered (see $mailbox_log)"
}
stop_mailbox() { # whichever holds the port
  kill "$mailbox_pid" 2>/dev/null || true
  wait "$mailbox_pid" 2>/dev/null || true
}
start_mailbox

# --- two providers ------------------------------------------------------------
step 900 "two providers"
# Offers outlive their Agents on chain: zones of this run only, so that no
# workload goes to a dead Agent of an earlier one.
zone_suffix="$(date +%s)-$$"
declare -a zones=("k8a-$zone_suffix" "k8b-$zone_suffix")
agent_env() { # index: what that Agent's process is started with
  # Read by launch_agent alone: the suite's own docker stays on the host.
  export E2E_AGENT_DOCKER_HOST="unix://$(docker_socket "$1")"
  export OPENINFRA_MESH_ENABLED=true
  export OPENINFRA_MESH_HELPER_SOCKET="$(mesh_socket "$1")"
  export OPENINFRA_MESH_PORTS="$((51900 + $1 * 20))-$((51919 + $1 * 20))"
  export OPENINFRA_MESH_ENDPOINT="$(link_address "$1")" # slice 2
  unset OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV
}
restart_agent() { # index, after agent_env
  launch_agent "${agent_dirs[$1]}" "${agent_dirs[$1]}/agent.pid"
}
for n in 0 1; do
  agent_dir="$(mktemp -d)"
  agent_dirs+=("$agent_dir")
  agent_env "$n"
  E2E_AGENT_ZONE="${zones[$n]}" start_chain_mode_agent "$agent_dir" "$((50131 + n))" \
    "$chain_spec_path" "$agent_dir/agent.pid" pull "$mailbox_url" >/dev/null \
    || fail "agent $n failed to join or start"
  wait_until 30 1 "agent $n's mesh controller" grep -q "the mesh controller is running" "$agent_dir/start.log" \
    || { tail -20 "$agent_dir/start.log" >&2; fail "agent $n did not start its mesh controller"; }
  wait_until 120 2 "agent $n's encryption key" \
    grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
    || fail "agent $n never published its encryption key"
  account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)"
  wait_until 180 5 "agent $n's on-chain offer" \
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$account" \
    || { grep -iE "offer|warn|error" "$agent_dir/start.log" | tail -20 >&2; fail "agent $n's offer never landed"; }
  log "agent $n ready ($account, zone ${zones[$n]})"
done

# Both offers are on chain: the Control Plane has no further part.
"${compose[@]}" stop control-plane >/dev/null || fail "could not stop control-plane"
register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
log "control-plane STOPPED for the rest of the suite"

# --- tenants and workloads ----------------------------------------------------
step 900 "tenants and workloads"
new_tenant() { # name
  head -c 32 /dev/urandom >"$test_dir/$1.key"
  chmod 600 "$test_dir/$1.key"
  local account
  account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$test_dir/$1.key")"
  SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$account:suite99-$1" >"$test_dir/fund-$1.log" 2>&1 \
    || fail "funding $1 failed: $(cat "$test_dir/fund-$1.log")"
}
new_tenant tenant
new_tenant other

declare -A lease=() cont=() address=() on=()
network_tag=""
running_container() { [[ -n "$(dm "$1" ps -q --filter "name=openinfra-$2")" ]]; }
in_container() { # name command...
  local name="$1"
  shift
  dm "${on[$name]}" exec "${cont[$name]}" "$@"
}
submit() { # name tenant zone [duration-blocks]
  local workload out
  workload="$(uuidgen)"
  out="$test_dir/submit-$1.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$test_dir/$2.key" --chain "$chain_rpc" \
    --mailboxes "$mailbox_url" --image "$image" --workload-id "$workload" \
    --cpu-millicores 250 --ram-mb 128 --storage-gb 1 --zone "$3" \
    --duration-blocks "${4:-20000}" --wait-secs 120 >"$out" 2>&1 \
    || { cat "$out" >&2; fail "tenantctl submit failed for $1 (a scheduling decision that never finalizes usually means the chain's OnChainSchedulingEnabled flag is off: 'make dev-up' turns it on)"; }
  lease[$1]="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  on[$1]=0
  [[ "$3" == "${zones[0]}" ]] || on[$1]=1
  wait_until 240 3 "workload $1" running_container "${on[$1]}" "$workload" \
    || { grep -iE "warn|error" "${agent_dirs[${on[$1]}]}/start.log" | tail -20 >&2; fail "workload $1 never ran"; }
  cont[$1]="$(dm "${on[$1]}" ps -q --filter "name=openinfra-$workload" | head -1)"
  dm "${on[$1]}" exec -u 0 "${cont[$1]}" sh -c "echo nonce-$1-$workload >/usr/share/nginx/html/nonce" \
    || fail "cannot write $1's nonce"
  log "workload $1: lease ${lease[$1]} in zone $3"
}
nonce_of() { in_container "$1" cat /usr/share/nginx/html/nonce; }
fetches() { # from to: the other's content, not only a connection
  local got
  got="$(in_container "$1" wget -q -T 3 -O - "http://${address[$2]}:8080/nonce" 2>/dev/null)" || return 1
  [[ "$got" == "$(nonce_of "$2")" ]]
}
cut_off() { ! fetches "$1" "$2"; }
wg_in() { # name args...: wg inside that workload's namespace
  local name="$1" pid
  pid="$(dm "${on[$name]}" inspect -f '{{.State.Pid}}' "${cont[$name]}")"
  shift
  dm "${on[$name]}" exec "$helper" nsenter -t "$pid" -n "$@"
}
interfaces() { wg_in "$1" wg show interfaces | wc -w; }
peers() { wg_in "$1" wg show all peers | wc -l; }
is() { [[ "$($1 "$2")" == "$3" ]]; } # function name expected

mesh() { "$E2E_BIN_DIR/tenantctl" mesh "$@" --chain "$chain_rpc"; }
join() { # name tenant
  local out slot
  out="$(mesh add --wallet "$test_dir/$2.key" --network "$network" --lease-id "${lease[$1]}")" \
    || fail "mesh add failed for $1"
  slot="$(sed -n 's/.*slot \([0-9]*\).*/\1/p' <<<"$out")"
  [[ "$slot" =~ ^[0-9]+$ ]] || fail "no slot in: $out"
  address[$1]="10.254.0.$((slot + 1))"
  network_tag="$(sed -n 's/^network tag: //p' <<<"$out")"
}
leave() { mesh remove --wallet "$test_dir/tenant.key" --lease-id "${lease[$1]}" >/dev/null || fail "mesh remove failed for $1"; }
status_of() { (cd "${agent_dirs[$1]}" && "$E2E_BIN_DIR/agent-cli" status); } # agent index
# Read whole first: under pipefail a `grep -q` that stops early fails the
# pipeline, and row 5 asserts that this is false.
shows() { grep -q "peer lease ${lease[$2]}: $3" <<<"$(status_of "$1")"; }
dump_and_fail() {
  for m in 0 1; do
    dm "$m" logs "$helper" 2>&1 | tail -20 >&2 || true
  done
  for dir in "${agent_dirs[@]}"; do
    grep -i mesh "$dir/start.log" | tail -15 >&2 || true
  done
  grep -i peer "$mailbox_log" | tail -10 >&2 || true
  fail "$1"
}

submit a tenant "${zones[0]}"
submit b tenant "${zones[1]}"
submit n tenant "${zones[0]}" # joins nothing
submit o other "${zones[0]}"  # another tenant, a network of the same name

step 700 "rows 1 to 3"
# --- row 1 ----------------------------------------------------------------------
for w in a b n o; do
  is interfaces "$w" 0 || fail "row 1: workload $w has a mesh interface before any network"
done
log "row 1  no network, no mesh interface: PASS"

# --- row 2 (C1) -----------------------------------------------------------------
# Everything machine 0 sends and receives: its link and its container bridges.
capture_start() {
  dm 0 rm -f openinfra-e2e-capture >/dev/null 2>&1 || true
  dm 0 run -d --name openinfra-e2e-capture --network host --cap-add NET_ADMIN --cap-add NET_RAW \
    -v /e2e/cap:/cap --entrypoint tcpdump "$helper_image" -Z root -i any -U -s 0 -w "/cap/$1.pcap" >/dev/null \
    || fail "the capture did not start"
  sleep 3
}
capture_stop() { sleep 2; dm 0 stop openinfra-e2e-capture >/dev/null; dm 0 rm openinfra-e2e-capture >/dev/null; }
captures="$test_dir/machine-0/cap"

# The capture does see a nonce sent in clear: without this, row 2 proves nothing.
capture_start control
# Whatever the Agent's workload network is called: the container is in one.
bridge_a="$(dm 0 inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${cont[a]}")"
[[ "$bridge_a" == 172.28.* ]] || fail "row 2: A's container address $bridge_a is not from machine a's range"
bridge_read() { docker exec "${machine[$1]}" wget -q -T 3 -O - "http://$bridge_a:8080/nonce" 2>/dev/null; }
[[ "$(bridge_read 0)" == "$(nonce_of a)" ]] || fail "row 2: machine a cannot read A's nonce over its own bridge"
capture_stop
grep -aqF "$(nonce_of a)" "$captures/control.pcap" || fail "row 2: the capture does not see clear traffic"
# Two machines: A's container address leads nowhere from the other one.
! bridge_read 1 >/dev/null || fail "row 2: machine b reaches A's container without the tunnel"
! in_container b wget -q -T 3 -O - "http://$bridge_a:8080/nonce" >/dev/null 2>&1 \
  || fail "row 2: B reaches A's container without the tunnel"

join a tenant
join b tenant
join o other
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 2: A never read B's nonce"
wait_until 60 3 "B to fetch A's nonce" fetches b a || dump_and_fail "row 2: B never read A's nonce"
capture_start overlay
fetches a b && fetches b a || dump_and_fail "row 2: the exchange stopped under the capture"
capture_stop
for w in a b; do
  ! grep -aqF "$(nonce_of "$w")" "$captures/overlay.pcap" || fail "row 2: $w's nonce crossed the host in clear"
done
datagrams="$(dm 0 run --rm --network none -v /e2e/cap:/cap --entrypoint tcpdump "$helper_image" \
  -Z root -r /cap/overlay.pcap -n 'udp portrange 51900-51939' 2>/dev/null)" || datagrams=""
[[ -n "$datagrams" ]] \
  || fail "row 2: no WireGuard datagram in the capture"
running="$("${compose[@]}" ps --status running --services)" || fail "row 2: cannot list the services"
! grep -qx control-plane <<<"$running" \
  || fail "row 2: the control plane is running"
# IP forwarding is off in each member's container after the attach: the value the container itself reports.
for w in a b; do
  [[ "$(in_container "$w" cat /proc/sys/net/ipv4/ip_forward)" == "0" ]] \
    || fail "row 2: $w's container has IP forwarding on after the attach"
done
log "row 2  K8: two providers, content both ways, never in clear, no Control Plane: PASS"
# Source address (DP103 tenant line): what a's container sees as the address of a fetch from b over the mesh.
# Its nginx access log holds the peer address; the tenant line is written from this value, and it is only printed.
fetches b a || fail "source line: b cannot fetch from a"
# The nginx image links its access log to stdout, so the line is read from `docker logs`, not from the file: the
# last /nonce request names the peer. Each read has a time limit, and the line is waited for a few seconds (it is
# written after the response).
source_line() { timeout 20 docker -H "unix://$(docker_socket "${on[a]}")" logs "${cont[a]}" 2>&1 | grep '"GET /nonce' | tail -1; }
source_addr=""
for _ in 1 2 3 4 5 6 7 8 9 10; do # at most 20 s: the line is written after the response
  source_addr="$(source_line | awk '{print $1}')" || source_addr=""
  [[ -n "$source_addr" ]] && break
  sleep 2
done
[[ -n "$source_addr" ]] || fail "source line: a's log names no source address"
log "source address of b's fetch as a sees it: $source_addr"
# Docker read-back (DP103): the subnet of a real container and network, read back from the daemon.
# Bounded: the test binary is built above, so this is a run of one test, with a time limit of its own.
timeout 300 bash -c "cd '$repo_root/provider-agent' && cargo test --quiet -p agent-executor a_containers_subnet_is_read_back_from_docker -- --ignored" \
  || fail "docker read-back: the subnet of a container was not read back, or the test timed out"
log "docker read-back: PASS"

# --- row 3 (C2, C8) ---------------------------------------------------------------
for from in n o; do
  for to in a b; do
    cut_off "$from" "$to" || fail "row 3: $from reads $to's nonce"
  done
done
is interfaces n 0 || fail "row 3: a workload in no network has an interface"
is peers o 0 || fail "row 3: the other tenant's network has a peer"
is peers a 1 || fail "row 3: A has a peer besides B"
log "row 3  no network and another tenant get nothing: PASS"
if [[ "${E2E_MESH_ROWS:-}" == "k8" ]]; then
  log "E2E_MESH_ROWS=k8: rows 4 to 9 not run"
  exit 0
fi

step 400 "row 4"
# --- row 4 (C11) --------------------------------------------------------------------
keys_before="$(wg_in b wg show all peers)"
stop_agent 1
agent_env 1
restart_agent 1 || fail "row 4: B's Agent did not restart"
wait_until 90 3 "A to fetch B's nonce again" fetches a b || dump_and_fail "row 4: no traffic after the restart"
is interfaces b 1 || fail "row 4: B does not have exactly one mesh interface"
[[ "$(wg_in b wg show all peers)" == "$keys_before" ]] || fail "row 4: B's peers changed"
log "row 4  a restarted Agent reconciles to the same tunnel: PASS"

step 600 "row 5"
# --- row 5 (C7) -----------------------------------------------------------------------
# What machine b receives from the tunnel: the only path between the two.
cut() { dm 1 exec "$helper" iptables "$1" INPUT -p udp --dport 51900:51939 -j DROP; }
cut -I
wait_until "$UNREACHABLE_BOUND" 5 "A to report B unreachable" shows 0 b unreachable \
  || dump_and_fail "row 5: B is not reported unreachable within ${UNREACHABLE_BOUND}s"
! shows 0 b connected || fail "row 5: B is still reported connected"
cut_off a b || fail "row 5: A reads B's nonce with the tunnel cut"
cut_off b a || fail "row 5: B reads A's nonce with the tunnel cut"
cut -D
wait_until 180 5 "A to report B connected again" shows 0 b connected || dump_and_fail "row 5: B never came back"
log "row 5  a cut path is reported unreachable, never connected: PASS"

step 400 "row 6"
# --- row 6 (C3, C5: the removed machine) ------------------------------------------------
stop_agent 1
stopped_at=$SECONDS
is peers b 1 || fail "row 6: B lost its peer before it left"
leave b
wait_until "$REVOKE_BOUND" 1 "A to drop B" is peers a 0 || dump_and_fail "row 6: A keeps B after ${REVOKE_BOUND}s"
cut_off a b || fail "row 6: A still reads B's nonce"
cut_off b a || fail "row 6: the removed machine still reads A's nonce"
remaining=$((SILENT_HELPER_BOUND - (SECONDS - stopped_at)))
wait_until "$((remaining > 0 ? remaining : 1))" 3 "B's interface to go" is interfaces b 0 \
  || dump_and_fail "row 6: the helper left a stopped Agent's interface"
log "row 6  a removed machine is cut off, its stopped Agent's interface removed: PASS"

step 500 "row 7"
# --- row 7 (C3, C5: a live Agent) ---------------------------------------------------------
agent_env 1
restart_agent 1 || fail "row 7: B's Agent did not restart"
join b tenant
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 7: B did not rejoin"
leave b
wait_until "$REVOKE_BOUND" 1 "A to drop B" is peers a 0 || dump_and_fail "row 7: A keeps B after ${REVOKE_BOUND}s"
cut_off a b || fail "row 7: A still reads B's nonce"
wait_until "$REVOKE_BOUND" 1 "B's interface to go" is interfaces b 0 || dump_and_fail "row 7: B keeps its interface"
log "row 7  a member that leaves is cut off within the bound: PASS"

step 1400 "row 8"
# --- row 8 (C4) -----------------------------------------------------------------------------
submit e tenant "${zones[1]}" 300 # about 15 minutes
join e tenant
wait_until 180 3 "A to fetch E's nonce" fetches a e || dump_and_fail "row 8: E was never reached"
wait_until 960 10 "A to drop E at its end block" is peers a 0 || dump_and_fail "row 8: A keeps an ended lease"
cut_off a e || fail "row 8: A still reads an ended lease's nonce"
log "row 8  a lease that ends while connected is cut off: PASS"

step 500 "row 9"
# --- row 9 (C13) -------------------------------------------------------------------------------
join b tenant
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 9: B did not rejoin"
stop_agent 0
agent_env 0
export OPENINFRA_MESH_ENABLED=false
restart_agent 0 || fail "row 9: A's Agent did not restart"
wait_until "$REVOKE_BOUND" 1 "A's interface to go" is interfaces a 0 \
  || dump_and_fail "row 9: the mesh is off and A keeps its interface"
cut_off a b || fail "row 9: traffic still passes with the mesh off"
cut_off b a || fail "row 9: B still reads A's nonce with A's mesh off"
log "row 9  mesh off leaves no interface and no traffic: PASS"

step 900 "rows 10 and 11"
# --- row 10 (C6, C9): a mailbox that lies -----------------------------------------------------
genesis="$(node_genesis_hash)"
[[ -n "$genesis" ]] || fail "row 10: cannot read the genesis hash"
consumer="$("$E2E_BIN_DIR/tenantctl" account --wallet "$test_dir/tenant.key")"
rpc_result() { # method params
  curl -sf -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$chain_rpc" |
    python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["result"]))'
}
finalized() {
  local head
  head="$(rpc_result chain_getFinalizedHead '[]')"
  rpc_result chain_getHeader "[$head]" | python3 -c 'import json, sys; print(int(json.load(sys.stdin)["number"], 16))'
}
wg_key() { wg_in "$1" wg show all public-key | awk '{print $2}' | base64 -d | od -An -tx1 | tr -d ' \n'; }
says() { grep -q "peer lease ${lease[$2]}: [a-z]* ($3)" <<<"$(status_of "$1")"; } # agent index, workload, state
has_endpoint() { grep -qF "$1" <<<"$(wg_in a wg show all endpoints)"; }
rejoin_both() { # A in the lower slot: B's records then carry no encapsulation
  leave a
  leave b
  join a tenant
  join b tenant
  ((${address[a]##*.} < ${address[b]##*.})) || fail "A did not get the lower slot"
}

forged="$test_dir/forged.hex"
fake_log="$test_dir/fake-mailbox.log"
: >"$forged"
stop_agent 0
stop_mailbox
rejoin_both
python3 "$repo_root/tests/e2e/fixtures/fake-peer-mailbox.py" "$mailbox_port" "${lease[a]}" "$forged" >"$fake_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
agent_env 0
restart_agent 0 || fail "row 10: A's Agent did not restart"
wait_until 120 3 "both keys on chain, no record" says 0 b "no peer record" || dump_and_fail "row 10: A does not see B's key"
wait_until 60 2 "B's interface" is interfaces b 1 || dump_and_fail "row 10: B has no interface"
a_key="$(wg_key a)"
b_key="$(wg_key b)"
[[ ${#a_key} -eq 64 && ${#b_key} -eq 64 ]] || fail "row 10: cannot read the WireGuard keys"

record() { # wg-key sequence deadline ip:port -- signed by B, sealed to A
  "$forge" "${agent_dirs[1]}/identity.key" "${agent_dirs[0]}/encryption.key" "$genesis" "$consumer" "$network_tag" \
    "${lease[b]}" "${lease[a]}" "$1" "$a_key" "$2" "$3" "$4"
}
served() { grep -c "served 1 record" "$fake_log" || true; }
serve() { # the same: put it in the lying mailbox and wait until A has read it
  record "$@" >"$forged.new" || fail "the record tool failed"
  mv "$forged.new" "$forged"
  local before
  before="$(served)"
  read_again() { (($(served) >= before + 2)); }
  wait_until 60 2 "A to read the record" read_again || dump_and_fail "row 10: A never read the served record"
}
stays_without_peer() { # what it was
  sleep "$REFUSED_WAIT"
  is peers a 0 || dump_and_fail "row 10: A took $1"
}

block="$(finalized)"
serve "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" $((block + 600)) $((block + 900)) 11.203.0.1:51931
stays_without_peer "a record under a key the chain does not show"
block="$(finalized)"
serve "$b_key" $((block - 2)) $((block - 1)) 11.203.0.1:51931
stays_without_peer "an expired record"
# C12: a record that only its address is wrong with. A runs without the
# development switch, as in every row.
block="$(finalized)"
serve "$b_key" "$block" $((block + 1100)) 10.99.0.9:51931
stays_without_peer "a private address"
# The control for the three: the same tool and mailbox do give A a peer.
block="$(finalized)"
# A sequence is at least the block it was made at: forged ones stay there, so
# that B's own records are newer again when the real mailbox is back.
sequence="$block"
serve "$b_key" "$sequence" $((block + 1100)) 11.203.0.1:51931
wait_until 60 3 "A to take a good record" has_endpoint 11.203.0.1:51931 || dump_and_fail "row 10: A did not take a good record"
serve "$b_key" $((sequence - 500)) $((block + 1100)) 11.203.0.2:51932
for _ in $(seq 1 8); do
  ! has_endpoint 11.203.0.2: || dump_and_fail "row 10: A took an older record after a newer one"
  sleep $((REFUSED_WAIT / 8))
done
serve "$b_key" $((sequence + 1)) $((block + 1100)) 11.203.0.3:51933
wait_until 60 3 "A to take a newer record" has_endpoint 11.203.0.3:51933 || dump_and_fail "row 10: A did not take a newer record"
stop_mailbox
log "row 10 a key the chain does not show, an expired and a replayed record are refused: PASS"
log "row 11 a private address is refused, the same record with a public one taken: PASS"

step 700 "row 12"
# The real mailbox and a fresh membership again, for row 12 to have a tunnel to lose.
stop_agent 0
start_mailbox
rejoin_both
agent_env 0
restart_agent 0 || fail "row 12: A's Agent did not restart"
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 12: no traffic with the real mailbox back"

# --- row 12 (C10), last: the chain stops ------------------------------------------------------
register_cleanup "${compose[*]} start blockchain-node >/dev/null 2>&1 || true"
"${compose[@]}" stop blockchain-node >/dev/null || fail "row 12: could not stop the chain node"
no_peers() { is peers a 0 && is peers b 0; }
wait_until "$STALE_BOUND" 3 "every peer to be dropped" no_peers \
  || dump_and_fail "row 12: peers remain ${STALE_BOUND}s after the chain stopped"
cut_off a b || fail "row 12: A still reads B's nonce"
cut_off b a || fail "row 12: B still reads A's nonce"
log "row 12 the chain stopped, every peer is dropped: PASS"
step_done
