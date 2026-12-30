#!/usr/bin/env bash
# Suite 118: a provider that has rotated its key comes back by itself (ADR-027 §3, ADR-045 Amendment 9).
#
# A verify-mode Agent joins with a certificate of its own, runs a workload, and rotates its key (the rotation itself
# is suite 112's subject). Then, on that rotated Agent:
#   1. it was off for longer than its certificate's life: it joins again by itself, gets a new certificate, and its
#      heartbeat is accepted;
#   2. the Control Plane can't read the chain for more than 5 minutes: its heartbeats are refused for that reason, it
#      does not try to join for it, and a join is refused. Once the chain can be read, the running Agent's heartbeat is
#      accepted again with the same certificate, and a join is accepted;
#   3. its operator has asked for the bond back, and then its certificate runs out: the automatic join stops at the
#      operator's step, and nothing is sent to the chain (status, bond and account nonce stay as they were).
# The workload's container is the same one, never restarted, through all of it.
#
# A certificate lives for 12 hours at least, so rows 1 and 3 put an expired one in the stopped Agent's state: made
# with the dev authority, with an end date in the past. The suite first checks that the Control Plane refuses it, and
# accepts one made the same way that is still good. The Agent judges its certificate by that date, on its own clock.
# The chain is cut in row 2 for the Control Plane alone: it reads the node through a TCP proxy that the suite ends.
# The Agent and the suite read the node directly.
#
# NOT covered: a bond already withdrawn (the chain holds it for a day after the request).
#
# Precondition: the Compose stack is up (`make dev-up`). The suite recreates the Compose Control Plane and stops the
# Compose Agents, and puts both back on any exit. About 25 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy
ensure_shared_binaries
ensure_chainverify_tool
command -v openssl >/dev/null || fail "openssl is needed"
[[ -x "$E2E_BIN_DIR/killchain" ]] \
  || ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/killchain" ./cmd/killchain ) || fail "could not build cmd/killchain"
cargo build --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-core --example store_leaf \
  || fail "the certificate tool did not build"
store_leaf="${CARGO_TARGET_DIR:-$repo_root/provider-agent/target}/debug/examples/store_leaf"

chain_rpc_port="$(e2e_port BLOCKCHAIN_RPC_PORT 9944)"
chain_rpc="http://127.0.0.1:${chain_rpc_port}"
agent_port="$(e2e_port E2E_JOINS_AGAIN_AGENT_PORT 50118)"
proxy_port="$(e2e_port E2E_CHAIN_PROXY_PORT 50119)"
certs="$repo_root/deployments/local/certs"
cp_grpc="127.0.0.1:$(e2e_port CONTROL_PLANE_GRPC_PORT 50051)"
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- the Control Plane reads the chain through a proxy ------------------------------------------------------------
cp_container() { service_container_id control-plane; }
cp_label() { docker inspect --format "{{index .Config.Labels \"com.docker.compose.$1\"}}" "$(cp_container)"; }
IFS=, read -ra cp_files <<<"$(cp_label project.config_files)"
cp_project="$(cp_label project)"
[[ ${#cp_files[@]} -gt 0 && -n "$cp_project" ]] || fail "cannot read how the Control Plane was started"
cp_compose=(docker compose --env-file "$repo_root/.env" -p "$cp_project")
for file in "${cp_files[@]}"; do cp_compose+=(-f "$file"); done
default_rpc="$(control_plane_env SUBSTRATE_RPC_URL)"
[[ "$default_rpc" == "http://blockchain-node:9944" ]] || fail "the Control Plane reads the chain at '$default_rpc': this suite needs the default stack"
# The settings the running Control Plane was given from the shell, so that recreating it changes only the address.
for name in OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED OPENINFRA_EVENT_LOG_EARLIER_SIGNERS \
  OPENINFRA_METERING_COLLECTOR_ENABLED OPENINFRA_METERING_EPOCH OPENINFRA_LEAF_CERTIFICATE_TTL \
  FRONTEND_RELEASE_PUBLIC_KEY FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY; do
  export "$name=$(control_plane_env "$name")"
done
recreate_control_plane() { # [extra compose arguments]
  "${cp_compose[@]}" "$@" up -d --no-deps control-plane >&2 || return 1
  wait_service_healthy control-plane 120
}

# host.docker.internal is the gateway of Docker's default bridge: the proxy listens there only.
proxy_host="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
[[ "$proxy_host" =~ ^[0-9.]+$ ]] || fail "cannot read the address of Docker's bridge"
start_chain_proxy() { # sets proxy_pid
  "$E2E_BIN_DIR/chainverify" tcp-proxy --listen "$proxy_host:$proxy_port" --to "127.0.0.1:$chain_rpc_port" >>"$test_dir/proxy.log" 2>&1 &
  proxy_pid=$!
  register_cleanup "kill $proxy_pid >/dev/null 2>&1 || true"
  sleep 1
  kill -0 "$proxy_pid" 2>/dev/null || { cat "$test_dir/proxy.log" >&2; return 1; }
}
start_chain_proxy || fail "the proxy to the chain did not start"

declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for this suite: ${stopped_services[*]} (cleanup starts them again)"
fi
cat >"$test_dir/chain-through-proxy.yml" <<EOF
services:
  control-plane:
    environment:
      SUBSTRATE_RPC_URL: http://host.docker.internal:${proxy_port}
EOF
register_cleanup "recreate_control_plane || log 'cleanup: the Compose Control Plane was not restored'"
recreate_control_plane -f "$test_dir/chain-through-proxy.yml" || fail "the Control Plane did not come back behind the proxy"
[[ "$(control_plane_env SUBSTRATE_RPC_URL)" == "http://host.docker.internal:${proxy_port}" ]] \
  || fail "the Control Plane was not given the proxy's address"
log "the Control Plane reads the chain through $proxy_host:$proxy_port"

# --- the Agent, its workload, its rotation --------------------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export failed"
zone="e2e-118-$(date +%s)-$RANDOM"
agent_dir="$(mktemp -d)"
provider_id="$(E2E_AGENT_ZONE="$zone" E2E_AGENT_ENROLL=1 \
  start_chain_verify_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid")" \
  || fail "the Agent did not join and start"
# With the shared dev client identity set, an Agent never uses the certificate its join stores (as in suite 112).
unset TLS_CERT_FILE TLS_KEY_FILE
account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "the Agent's chain account is not 64-hex: '$account'"
state_path="$(sed -n 's/^  state_path: //p' "$agent_dir/config.yaml")"
[[ -d "$state_path" ]] || fail "the Agent's state folder '$state_path' is missing"
agent_log="$agent_dir/start.log"
log "the Agent joined as $provider_id"

wait_until 300 3 "the Agent's on-chain offer is finalized" \
  grep -q "the finalized offer matches this Agent's inventory" "$agent_log" \
  || { tail -n 40 "$agent_log" >&2 || true; fail "the Agent's offer did not reach the finalized state"; }

output="$(eval "$(agent_client_tls_env)"; "$E2E_BIN_DIR/controlplane-admin" create-user e2e-joins-again)" || fail "create-user failed"
user_id="$(sed -n 's/^user_id: //p' <<<"$output")"
api_key="$(sed -n 's/^api_key: //p' <<<"$output" | awk '{print $1}')"
[[ "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user returned no key"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';\" >/dev/null 2>&1 || true"
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
output="$(eval "$(agent_client_tls_env)"; OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$image_ref" 0.1 64 0 3600 --zone "$zone")" \
  || fail "the Control Plane did not take the workload"
workload="$(sed -n 's/^workload_id: //p' <<<"$output")"
[[ "$workload" =~ ^[0-9a-f-]{36}$ ]] || fail "no workload_id: $output"
register_cleanup "eval \"\$(agent_client_tls_env)\"; release_workload \"$api_key\" \"$workload\"; psql_exec \"DELETE FROM workloads WHERE workload_id='$workload';\" >/dev/null 2>&1 || true"
wait_until 180 3 "workload $workload is RUNNING" workload_state_is "$workload" RUNNING \
  || { tail -n 40 "$agent_log" >&2 || true; fail "workload $workload did not run"; }
container="$(psql_exec "SELECT container_id FROM workloads WHERE workload_id='$workload';" | tr -d '[:space:]')"
# The container's id and the time it started: the same text means that nothing stopped or replaced it.
container_print() { docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.State.Running}}' "$container" 2>/dev/null; }
container_before="$(container_print)"
[[ "$container_before" == *" true" ]] || fail "workload $workload has no running container"
same_container() { # <row>
  [[ "$(container_print)" == "$container_before" ]] \
    || fail "$1: the workload's container changed: '$container_before', then '$(container_print)'"
}

stop_agent() {
  local pid
  pid="$(cat "$agent_dir/agent.pid")"
  kill "$pid" 2>/dev/null || true
  wait_until 60 1 "the Agent to exit" bash -c "! kill -0 $pid 2>/dev/null || grep -q '^State:.Z' /proc/$pid/status" || fail "the Agent did not exit"
}
certificates() { psql_exec "SELECT COUNT(*) FROM provider_certificates WHERE provider_id='$provider_id';" | tr -d '[:space:]'; }
agent_logged() { grep -qF "$1" "$agent_log"; }
wait_log() { # <seconds> <text>
  wait_until "$1" 3 "the Agent to log: $2" agent_logged "$2" \
    || { tail -n 80 "$agent_log" >&2 || true; fail "the Agent never logged: $2 (see $agent_log)"; }
}
joining_text="this Agent's certificate was refused or has expired: joining again"

SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$account:suite118-rotation" >/dev/null || fail "could not top up the provider's account"
stop_agent
rotate_out="$(cd "$agent_dir" && env -u OPENINFRA_AGENT_PORTAL_KEYS_FILE "$E2E_BIN_DIR/agent-cli" rotate-key 2>&1)" \
  || fail "agent-cli rotate-key failed: $rotate_out"
grep -q "^Rotated: the provider account $account " <<<"$rotate_out" || fail "rotate-key reported no new key: $rotate_out"
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "the Agent did not start after the rotation"
wait_log 300 "heartbeat accepted"
log "the Agent rotated its key, and its heartbeat is accepted"

# make_certificate <folder> <start> <end> -- a certificate for this provider, signed by the dev authority. The dates are
# `date -d` texts.
make_certificate() {
  local dir="$1"
  mkdir -p "$dir"
  openssl req -newkey ed25519 -nodes -subj "/CN=$provider_id" -keyout "$dir/key.pem" -out "$dir/leaf.csr" >/dev/null 2>&1 || return 1
  : >"$dir/index.txt"
  cat >"$dir/ca.cnf" <<EOF
[ca]
default_ca = dev
[dev]
database = $dir/index.txt
new_certs_dir = $dir
rand_serial = yes
unique_subject = no
default_md = default
policy = any
[any]
commonName = supplied
EOF
  openssl ca -batch -notext -config "$dir/ca.cnf" -cert "$certs/ca.crt" -keyfile "$certs/ca.key" -in "$dir/leaf.csr" \
    -out "$dir/leaf.pem" -startdate "$(date -u -d "$2" +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d "$3" +%Y%m%d%H%M%SZ)" \
    >"$dir/ca.log" 2>&1 || { cat "$dir/ca.log" >&2; return 1; }
}

# control_plane_answer <folder> -- "refused" when the Control Plane ends the TLS connection over this certificate,
# "accepted" when it keeps it open for the 5 seconds the client stays, else "no answer".
control_plane_answer() {
  local out="$1/s_client.out"
  sleep 5 | timeout 20 openssl s_client -connect "$cp_grpc" -servername control-plane -alpn h2 -tls1_3 -groups X25519 \
    -CAfile "$certs/ca.crt" -verify_return_error -cert "$1/leaf.pem" -key "$1/key.pem" >"$out" 2>&1 || true
  if grep -q "alert bad certificate" "$out"; then
    echo refused
  elif grep -q "Verify return code: 0 (ok)" "$out" && ! grep -qi "alert\|error" "$out"; then
    echo accepted
  else
    echo "no answer"
  fi
}

# expire_certificate -- the stopped Agent's certificate becomes one that ran out an hour ago. The Control Plane itself
# must refuse it for its dates: it accepts one made the same way that is still good.
expire_certificate() {
  local expired="$test_dir/expired" good="$test_dir/good" expiry answer
  make_certificate "$expired" "25 hours ago" "1 hour ago" || return 1
  make_certificate "$good" "1 hour ago" "1 hour" || return 1
  answer="$(control_plane_answer "$good")"
  [[ "$answer" == accepted ]] || { log "the Control Plane's answer to a good certificate: $answer"; tail -n 20 "$good/s_client.out" >&2; return 1; }
  answer="$(control_plane_answer "$expired")"
  [[ "$answer" == refused ]] || { log "the Control Plane's answer to an expired certificate: $answer"; tail -n 20 "$expired/s_client.out" >&2; return 1; }
  log "the Control Plane refuses the expired certificate, and accepts its twin that is still good"
  expiry="$(date -d "$(openssl x509 -in "$expired/leaf.pem" -noout -enddate | cut -d= -f2)" +%s)"
  ((expiry < $(date +%s))) || { log "the made certificate has not run out"; return 1; }
  "$store_leaf" "$state_path" "$expired/leaf.pem" "$expired/key.pem" "118$expiry" "$expiry"
}

# --- 1. off for longer than the certificate's life ------------------------------------------------------------------
stop_agent
expire_certificate || fail "could not put an expired certificate in the Agent's state"
issued_before="$(certificates)"
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row 1: the Agent did not start"
wait_log 60 "$joining_text"
agent_logged "heartbeat accepted" && fail "row 1: a heartbeat was accepted before the join"
wait_log 300 "joined again: the new certificate is stored"
wait_log 60 "heartbeat accepted"
issued_after="$(certificates)"
((issued_after == issued_before + 1)) || fail "row 1: the Control Plane issued $((issued_after - issued_before)) certificates, want 1"
workload_state_is "$workload" RUNNING || fail "row 1: workload $workload is $(workload_state "$workload")"
same_container "row 1"
log "row 1 passed: off for longer than its certificate's life, the Agent joined again by itself, and its workload never stopped"

# --- 2. a chain the Control Plane can't read --------------------------------------------------------------------------
stale_text="the provider's key in force was not read from the chain recently enough"
agent_logged "$stale_text" && fail "row 2: the refusal is in the log before the chain is cut"
joins_before="$(grep -cF "$joining_text" "$agent_log")"
issued_before="$(certificates)"
kill "$proxy_pid"
cut_at=$SECONDS
wait_log 480 "$stale_text"
((SECONDS - cut_at >= 240)) || fail "row 2: heartbeats were refused after only $((SECONDS - cut_at)) s"
log "row 2: heartbeats are refused $((SECONDS - cut_at)) s after the chain was cut"
# Two more heartbeats: the Agent must not take this refusal for one that a join cures.
sleep 40
[[ "$(grep -cF "$joining_text" "$agent_log")" == "$joins_before" ]] || fail "row 2: the Agent tried to join again because of the Control Plane's own old read"
stop_agent
if (cd "$agent_dir" && timeout 200 "$E2E_BIN_DIR/agent-cli" join) >"$test_dir/stale-join.out" 2>&1; then
  fail "row 2: a join was accepted while the Control Plane can't read the chain: $(cat "$test_dir/stale-join.out")"
fi
grep -q "the finalized chain could not be read" "$test_dir/stale-join.out" \
  || { tail -n 40 "$test_dir/stale-join.out" >&2; fail "row 2: the join failed, but not for the chain"; }
[[ "$(certificates)" == "$issued_before" ]] || fail "row 2: a certificate was issued while the Control Plane can't read the chain"
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row 2: the Agent did not start"
wait_log 90 "$stale_text"
start_chain_proxy || fail "the proxy to the chain did not start again"
wait_log 180 "heartbeat accepted"
agent_logged "$joining_text" && fail "row 2: the Agent joined again, although its certificate was good"
[[ "$(certificates)" == "$issued_before" ]] || fail "row 2: a certificate was issued for an outage that needs none"
# The opposite of the refused join: the same command, now that the chain can be read.
stop_agent
(cd "$agent_dir" && timeout 200 "$E2E_BIN_DIR/agent-cli" join) >"$test_dir/join.out" 2>&1 \
  || { tail -n 40 "$test_dir/join.out" >&2; fail "row 2: the join is still refused, although the chain can be read"; }
[[ "$(certificates)" == "$((issued_before + 1))" ]] || fail "row 2: the join issued no certificate"
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row 2: the Agent did not start after the join"
wait_log 90 "heartbeat accepted"
same_container "row 2"
log "row 2 passed: no heartbeat and no join while the chain can't be read; then the running Agent's heartbeat is accepted, and a join too"

# --- 3. the bond is on its way out when the certificate runs out --------------------------------------------------------
"$E2E_BIN_DIR/killchain" provider-unbond -rpc "$chain_rpc" -identity "$agent_dir/identity.key" || fail "row 3: request_unbond was not included"
provider_state() { "$E2E_BIN_DIR/killchain" provider-state -rpc "$chain_rpc" -provider "$account"; }
unbonding() { [[ "$(provider_state)" == "status=Verified bond=exiting:"* ]]; }
wait_until 120 3 "the bond to be on its way out" unbonding || fail "row 3: the provider is at: $(provider_state)"
stop_agent
expire_certificate || fail "row 3: could not put an expired certificate in the Agent's state"
state_before="$(provider_state)"
issued_before="$(certificates)"
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row 3: the Agent did not start"
stop_text="which only the operator's join may run"
stopped_twice() { (("$(grep -cF "$stop_text" "$agent_log")" >= 2)); }
wait_until 420 5 "the automatic join to stop twice at the operator's step" stopped_twice \
  || { tail -n 80 "$agent_log" >&2 || true; fail "row 3: the automatic join did not stop at the operator's step"; }
sleep 30
[[ "$(provider_state)" == "$state_before" ]] || fail "row 3: the provider was at '$state_before' and is at '$(provider_state)'"
[[ "$(certificates)" == "$issued_before" ]] || fail "row 3: a certificate was issued to a provider that is not active"
same_container "row 3"
log "row 3 passed: the automatic join stopped ($(grep -oE 'the automatic join stops at the [a-z]+ step' "$agent_log" | head -n 1)), and nothing was sent to the chain ($state_before)"

log "suite 118 passed"
