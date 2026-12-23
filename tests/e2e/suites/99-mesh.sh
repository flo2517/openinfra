#!/usr/bin/env bash
# Suite 99: ADR-065, the kill test's K8 -- two workloads of one tenant network,
# on two providers, reach each other with the Control Plane STOPPED. Two
# disposable pull-mode Agents (zones k8a and k8b), tenant-signed workloads,
# membership by the tenant's own transactions (tenantctl mesh), and the real
# openinfra-mesh-helper with kernel WireGuard.
#
# Never run yet with kernel WireGuard.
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
#
# Rows:
#   1  before the network, no workload has a mesh interface               (C2)
#   2  A and B fetch each other's nonce over the overlay; the nonce never
#      crosses the host in clear; the Control Plane is stopped            (C1)
#   3  a workload in no network and another tenant's get nothing      (C2, C8)
#   4  B's Agent restarts: the same tunnel comes back, no other one       (C11)
#   5  a cut path is reported unreachable, never connected                (C7)
#   6  a removed machine does not stay connected: B's Agent is stopped, B
#      leaves, A drops it, and B's helper removes B's interface       (C3, C5)
#   7  a member of a live Agent leaves and is cut off                 (C3, C5)
#   8  a lease that ends while connected is cut off                       (C4)
#   9  mesh off on A: no interface, no traffic                            (C13)
#
# Not proven here, proven by unit tests of agent-mesh: a record under a key the
# chain does not show (C6) and replayed or expired records (C9) in
# records_are_refused_when_replayed_expired_forged_or_private; a stale
# finality (C10) in an_old_view_drops_every_peer_and_so_does_a_long_outage.
# C12 (private address refused) is NOT shown: one machine, so both Agents run
# with OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV=true.
# "Two providers" are two accounts and two Agents on one Docker engine; the
# workload bridge between them is checked to carry nothing.
#
# The helper is a very privileged container (below), so outside GitHub Actions
# the suite refuses to start unless E2E_MESH_PRIVILEGED=1 asks for it.
#
# Prerequisites (failing by name, never skipped):
#   - the full stack (make dev-up), with a runtime that has pallet-mesh and
#     on-chain scheduling enabled; a fresh chain (see suite 70's header);
#   - a kernel with WireGuard, and a Docker engine whose Unix sockets the host
#     can reach;
#   - nothing is installed on the host: the helper runs as a container that
#     shares the host's network and PID namespaces and holds the Docker
#     socket, as it does on a provider. It uses UDP ports 51900-51939. The
#     helper image needs iptables and tcpdump for rows 2 and 5.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Before anything is built or started: never by surprise on somebody's machine.
if [[ "${GITHUB_ACTIONS:-}" != "true" && "${E2E_MESH_PRIVILEGED:-}" != "1" ]]; then
  fail "this suite starts a container with the host's network and PID namespaces, CAP_SYS_ADMIN and the Docker socket; set E2E_MESH_PRIVILEGED=1 to allow it on this machine"
fi

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
# A page server that runs without privileges, as a workload must.
image_tag="docker.io/nginxinc/nginx-unprivileged:alpine"
docker pull -q "$image_tag" >/dev/null || fail "cannot pull $image_tag"
image="$(docker inspect --format='{{index .RepoDigests 0}}' "$image_tag")"
REVOKE_BOUND=25
UNREACHABLE_BOUND=210
SILENT_HELPER_BOUND=150
network="e2e-k8"

if [[ -z "${E2E_BIN_DIR:-}" ]]; then
  E2E_BIN_DIR="$(mktemp -d)"
  export E2E_BIN_DIR
  register_cleanup "rm -rf \"$E2E_BIN_DIR\""
fi
log "building the mailbox and tenantctl"
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# A restart needs the port again: wait for the process, not only signal it.
stop_agent() { # agent index
  local pid
  pid="$(cat "${agent_dirs[$1]}/agent.pid")"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

# --- the mesh helper ----------------------------------------------------------
helper_image="openinfra-e2e-mesh-helper"
helper="openinfra-e2e-mesh-helper"
log "building the mesh helper image"
DOCKER_BUILDKIT=1 docker build -q -f "$repo_root/tests/e2e/fixtures/mesh-helper.Dockerfile" \
  -t "$helper_image" "$repo_root" >/dev/null || fail "the mesh helper image did not build"

# The helper wants a socket directory that only root writes to, below another
# one: it has no capability to write past file permissions, so a container makes
# that parent as root, and one removes what is in it again.
mesh_host_dir="$test_dir/mesh-host"
docker run --rm --network none -v "$test_dir:/d" --entrypoint mkdir "$helper_image" -m 0755 /d/mesh-host \
  || fail "cannot make the helper's directory"
mesh_socket="$mesh_host_dir/sock/mesh.sock"
docker rm -f "$helper" >/dev/null 2>&1 || true
register_cleanup "docker run --rm --network none -v \"$test_dir:/d\" --entrypoint rm $helper_image -rf /d/mesh-host >/dev/null 2>&1 || true"
register_cleanup "docker rm -f $helper >/dev/null 2>&1 || true"
docker run -d --name "$helper" --network host --pid host --cap-drop ALL \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add CHOWN \
  --security-opt apparmor=unconfined \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$mesh_host_dir:/host-run" \
  -e OPENINFRA_MESH_SOCKET=/host-run/sock/mesh.sock \
  -e OPENINFRA_MESH_AGENT_UID="$(id -u)" -e OPENINFRA_MESH_AGENT_GID="$(id -g)" \
  -e OPENINFRA_MESH_PORTS=51900-51939 \
  "$helper_image" >/dev/null || fail "the mesh helper did not start"
wait_until 20 1 "the helper's socket" test -S "$mesh_socket" \
  || { docker logs "$helper" >&2 || true; fail "no helper socket at $mesh_socket (a Docker engine whose sockets the host reaches is needed)"; }
# The address peers dial: the one of the network namespace the helper is in.
mesh_endpoint="$(docker exec "$helper" ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
[[ "$mesh_endpoint" =~ ^[0-9.]+$ ]] || fail "cannot read the helper host's address"
log "mesh helper up, peers dial $mesh_endpoint"

# --- the stack's own providers stop: the suite's Agents are the candidates ----
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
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
( exec "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --peer-records ) \
  >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_answers() { curl -s -o /dev/null -w '%{http_code}' "$mailbox_url/envelopes/1" | grep -qE '404|400'; }
wait_until 15 1 "the mailbox" mailbox_answers || fail "the mailbox never answered (see $mailbox_log)"

# --- two providers ------------------------------------------------------------
declare -a agent_dirs=()
declare -a zones=(k8a k8b)
agent_env() { # index: what that Agent's process is started with
  export OPENINFRA_MESH_ENABLED=true
  export OPENINFRA_MESH_HELPER_SOCKET="$mesh_socket"
  export OPENINFRA_MESH_PORTS="$((51900 + $1 * 20))-$((51919 + $1 * 20))"
  export OPENINFRA_MESH_ENDPOINT="$mesh_endpoint" # slice 2
  export OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV=true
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
    || fail "agent $n's offer never landed"
  log "agent $n ready ($account, zone ${zones[$n]})"
done

# Both offers are on chain: the Control Plane has no further part.
"${compose[@]}" stop control-plane >/dev/null || fail "could not stop control-plane"
register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
log "control-plane STOPPED for the rest of the suite"

# --- tenants and workloads ----------------------------------------------------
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

declare -A lease=() cont=() address=()
running_container() { docker ps -q --filter "name=openinfra-$1" | grep -q .; }
submit() { # name tenant zone [duration-blocks]
  local workload out
  workload="$(uuidgen)"
  out="$test_dir/submit-$1.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$test_dir/$2.key" --chain "$chain_rpc" \
    --mailboxes "$mailbox_url" --image "$image" --workload-id "$workload" \
    --cpu-millicores 250 --ram-mb 128 --storage-gb 1 --zone "$3" \
    --duration-blocks "${4:-20000}" --wait-secs 120 >"$out" 2>&1 \
    || { cat "$out" >&2; fail "tenantctl submit failed for $1"; }
  lease[$1]="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  wait_until 240 3 "workload $1" running_container "$workload" || fail "workload $1 never ran"
  cont[$1]="$(docker ps -q --filter "name=openinfra-$workload" | head -1)"
  docker exec -u 0 "${cont[$1]}" sh -c "echo nonce-$1-$workload >/usr/share/nginx/html/nonce" \
    || fail "cannot write $1's nonce"
  log "workload $1: lease ${lease[$1]} in zone $3"
}
nonce_of() { docker exec "${cont[$1]}" cat /usr/share/nginx/html/nonce; }
fetches() { # from to: the other's content, not only a connection
  local got
  got="$(docker exec "${cont[$1]}" wget -q -T 3 -O - "http://${address[$2]}:8080/nonce" 2>/dev/null)" || return 1
  [[ "$got" == "$(nonce_of "$2")" ]]
}
cut_off() { ! fetches "$1" "$2"; }
wg_in() { # name args...: wg inside that workload's namespace
  local pid
  pid="$(docker inspect -f '{{.State.Pid}}' "${cont[$1]}")"
  shift
  docker exec "$helper" nsenter -t "$pid" -n "$@"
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
}
leave() { mesh remove --wallet "$test_dir/tenant.key" --lease-id "${lease[$1]}" >/dev/null || fail "mesh remove failed for $1"; }
status_of() { (cd "${agent_dirs[$1]}" && "$E2E_BIN_DIR/agent-cli" status); } # agent index
shows() { status_of "$1" | grep -q "peer lease ${lease[$2]}: $3"; }
dump_and_fail() {
  docker logs "$helper" 2>&1 | tail -20 >&2 || true
  for dir in "${agent_dirs[@]}"; do
    grep -i mesh "$dir/start.log" | tail -15 >&2 || true
  done
  grep -i peer "$mailbox_log" | tail -10 >&2 || true
  fail "$1"
}

submit a tenant k8a
submit b tenant k8b
submit n tenant k8a # joins nothing
submit o other k8a  # another tenant, a network of the same name

# --- row 1 ----------------------------------------------------------------------
for w in a b n o; do
  is interfaces "$w" 0 || fail "row 1: workload $w has a mesh interface before any network"
done
log "row 1  no network, no mesh interface: PASS"

# --- row 2 (C1) -----------------------------------------------------------------
capture_start() {
  docker rm -f openinfra-e2e-capture >/dev/null 2>&1 || true
  docker run -d --name openinfra-e2e-capture --network host --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$test_dir:/cap" --entrypoint tcpdump "$helper_image" -Z root -i any -U -s 0 -w "/cap/$1.pcap" >/dev/null \
    || fail "the capture did not start"
  sleep 3
}
capture_stop() { sleep 2; docker stop openinfra-e2e-capture >/dev/null; docker rm openinfra-e2e-capture >/dev/null; }
register_cleanup "docker rm -f openinfra-e2e-capture >/dev/null 2>&1 || true"

# The capture does see a nonce sent in clear: without this, row 2 proves nothing.
capture_start control
bridge_a="$(docker inspect -f '{{(index .NetworkSettings.Networks "openinfra-workloads").IPAddress}}' "${cont[a]}")"
curl -s -m 5 "http://$bridge_a:8080/nonce" >/dev/null || fail "row 2: the host cannot read A's nonce over the bridge"
capture_stop
grep -aqF "$(nonce_of a)" "$test_dir/control.pcap" || fail "row 2: the capture does not see clear traffic"

join a tenant
join b tenant
join o other
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 2: A never read B's nonce"
wait_until 60 3 "B to fetch A's nonce" fetches b a || dump_and_fail "row 2: B never read A's nonce"
capture_start overlay
fetches a b && fetches b a || dump_and_fail "row 2: the exchange stopped under the capture"
capture_stop
for w in a b; do
  ! grep -aqF "$(nonce_of "$w")" "$test_dir/overlay.pcap" || fail "row 2: $w's nonce crossed the host in clear"
done
docker run --rm --network none -v "$test_dir:/cap" --entrypoint tcpdump "$helper_image" \
  -Z root -r /cap/overlay.pcap -n 'udp portrange 51900-51939' 2>/dev/null | grep -q . \
  || fail "row 2: no WireGuard datagram in the capture"
! "${compose[@]}" ps --status running --services | grep -qx control-plane \
  || fail "row 2: the control plane is running"
log "row 2  K8: two providers, content both ways, never in clear, no Control Plane: PASS"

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

# --- row 4 (C11) --------------------------------------------------------------------
keys_before="$(wg_in b wg show all peers)"
stop_agent 1
agent_env 1
launch_agent "${agent_dirs[1]}" "${agent_dirs[1]}/agent.pid" || fail "row 4: B's Agent did not restart"
wait_until 90 3 "A to fetch B's nonce again" fetches a b || dump_and_fail "row 4: no traffic after the restart"
is interfaces b 1 || fail "row 4: B does not have exactly one mesh interface"
[[ "$(wg_in b wg show all peers)" == "$keys_before" ]] || fail "row 4: B's peers changed"
log "row 4  a restarted Agent reconciles to the same tunnel: PASS"

# --- row 5 (C7) -----------------------------------------------------------------------
cut() { docker exec "$helper" iptables "$1" INPUT -p udp --dport 51900:51939 -j DROP; }
register_cleanup "docker exec $helper iptables -D INPUT -p udp --dport 51900:51939 -j DROP >/dev/null 2>&1 || true"
cut -I
wait_until "$UNREACHABLE_BOUND" 5 "A to report B unreachable" shows 0 b unreachable \
  || dump_and_fail "row 5: B is not reported unreachable within ${UNREACHABLE_BOUND}s"
! shows 0 b connected || fail "row 5: B is still reported connected"
cut -D
wait_until 180 5 "A to report B connected again" shows 0 b connected || dump_and_fail "row 5: B never came back"
log "row 5  a cut path is reported unreachable, never connected: PASS"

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

# --- row 7 (C3, C5: a live Agent) ---------------------------------------------------------
agent_env 1
launch_agent "${agent_dirs[1]}" "${agent_dirs[1]}/agent.pid" || fail "row 7: B's Agent did not restart"
join b tenant
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 7: B did not rejoin"
leave b
wait_until "$REVOKE_BOUND" 1 "A to drop B" is peers a 0 || dump_and_fail "row 7: A keeps B after ${REVOKE_BOUND}s"
cut_off a b || fail "row 7: A still reads B's nonce"
wait_until "$REVOKE_BOUND" 1 "B's interface to go" is interfaces b 0 || dump_and_fail "row 7: B keeps its interface"
log "row 7  a member that leaves is cut off within the bound: PASS"

# --- row 8 (C4) -----------------------------------------------------------------------------
submit e tenant k8b 300 # about 15 minutes
join e tenant
wait_until 180 3 "A to fetch E's nonce" fetches a e || dump_and_fail "row 8: E was never reached"
wait_until 960 10 "A to drop E at its end block" is peers a 0 || dump_and_fail "row 8: A keeps an ended lease"
cut_off a e || fail "row 8: A still reads an ended lease's nonce"
log "row 8  a lease that ends while connected is cut off: PASS"

# --- row 9 (C13) -------------------------------------------------------------------------------
join b tenant
wait_until 180 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 9: B did not rejoin"
stop_agent 0
agent_env 0
export OPENINFRA_MESH_ENABLED=false
launch_agent "${agent_dirs[0]}" "${agent_dirs[0]}/agent.pid" || fail "row 9: A's Agent did not restart"
wait_until "$REVOKE_BOUND" 1 "A's interface to go" is interfaces a 0 \
  || dump_and_fail "row 9: the mesh is off and A keeps its interface"
cut_off a b || fail "row 9: traffic still passes with the mesh off"
cut_off b a || fail "row 9: B still reads A's nonce with A's mesh off"
log "row 9  mesh off leaves no interface and no traffic: PASS"
