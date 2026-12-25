#!/usr/bin/env bash
# The shared ingress stack (suites 102 and 109): a pull-mode Agent with a lease of this run's
# consumer, a loopback mailbox with its TLS listener, the relay, and the lease active. Sourced by a
# suite after its own variables are set (repo_root, E2E_SUITE_TAG). Leaves the gateway to the suite,
# since each suite runs its gateway with its own flags. Moved from suite 102 unchanged except for the
# the suite tag replaces the fixed 102 in paths; the Agent zone is agent_zone.
e2e_tag="${E2E_SUITE_TAG:-102}"
check_e2e_project() {
  [[ -n "${GITHUB_ACTIONS:-}" ]] && return 0
  local rpc_port project
  rpc_port="$(e2e_port BLOCKCHAIN_RPC_PORT 9944)"
  project="$(docker ps --filter label=com.docker.compose.service=blockchain-node \
    --filter "publish=$rpc_port" --format '{{.Label "com.docker.compose.project"}}' | head -n1)"
  [[ -n "$project" ]] || fail "no blockchain-node container publishes port $rpc_port"
  [[ "$project" == "openinfra-e2e" ]] && return 0
  [[ "$project" == "openinfra-${OPENINFRA_PORT_OFFSET:-0}" && "${OPENINFRA_PORT_OFFSET:-0}" != 0 ]] && return 0
  [[ -n "${E2E_ALLOWED_PROJECT:-}" && "$project" == "$E2E_ALLOWED_PROJECT" ]] && return 0
  fail "the blockchain-node on port $rpc_port is in compose project '$project': suite 102 runs only on openinfra-e2e or openinfra-<offset>"
}
check_e2e_project

# Host ports of this run's own processes, shifted by OPENINFRA_PORT_OFFSET (0 by default).
off="${OPENINFRA_PORT_OFFSET:-0}"
tls_port=$((28443 + off))
mailbox_port=$((28083 + off))
agent_port=$((50131 + off))
relay_port=$((20500 + off))
intake_port=$((28190 + off))
gateway_port=$((28191 + off))
gateway_sni_port=$((28192 + off))
ensure_shared_binaries
ensure_chainverify_tool

stack_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$stack_dir\""
# On exit, keep this run's logs (relay, gateway, mailbox, Agent) with every 64-hex value masked
# (accounts, keys), so a failed step can be read after the run. Registered after the cleanup above,
# so it runs before the folder is removed.
keep_run_logs() {
  local out=/tmp/e2e-logs/${e2e_tag}-ingress-declaration-last f
  mkdir -p "$out"
  for f in "$stack_dir/relay.log" "$stack_dir/gateway.log" "$stack_dir/mailbox.log" "$stack_dir/agent-start.log"; do
    [[ -f "$f" ]] && sed -E 's/[0-9a-fA-F]{64}/<64hex>/g' "$f" >"$out/$(basename "$f")"
  done
  return 0
}
register_cleanup "keep_run_logs"
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"
(cd "$repo_root/control-plane" && go build -o "$stack_dir/tenantctl" ./cmd/tenantctl \
  && go build -o "$stack_dir/mailbox" ./cmd/mailbox \
  && go build -o "$stack_dir/gateway" ./cmd/gateway \
  && go build -o "$stack_dir/gwtool" ./cmd/gwtool) || fail "a tool does not build"

# The runtime the tenant encodes against must be the chain's (suite 70's gate).
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain_rpc")"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
[[ "$chain_spec_version" == "$tenant_spec_version" && "$chain_tx_version" == "$tenant_tx_version" ]] \
  || fail "the chain's runtime (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version)"

rpc_result() {
  curl -s -H 'Content-Type: application/json' --data "$1" "$chain_rpc" | jq -r '.result'
}
finalized_head_number() {
  local hash
  hash="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}')"
  rpc_result "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$hash\"]}" | jq -r '.number' | xargs printf '%d\n'
}

peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$stack_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" || fail "chain spec export failed"

# --- the TLS mailbox that takes the Agent's lease records (ADR-069 Amendment 3, steps 7 to 9) -----
certs="$stack_dir/certs"
mkdir -p "$certs"
openssl req -x509 -newkey ed25519 -nodes -keyout "$certs/ca.key" -out "$certs/ca.crt" -days 2 \
  -subj "/CN=suite102 CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null \
  && openssl req -newkey ed25519 -nodes -keyout "$certs/tls.key" -out "$certs/tls.csr" -subj "/CN=127.0.0.1" 2>/dev/null \
  && openssl x509 -req -in "$certs/tls.csr" -CA "$certs/ca.crt" -CAkey "$certs/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') -out "$certs/tls.crt" 2>/dev/null \
  || fail "could not make the mailbox certificates"
jq --arg url "https://127.0.0.1:${tls_port}" --rawfile ca "$certs/ca.crt" \
   '.properties.endpointMailboxes = [{url: $url, ca: $ca, operator: "E2E suite 102"}]' "$chain_spec_path" >"$chain_spec_path.new" \
  && mv "$chain_spec_path.new" "$chain_spec_path" || fail "could not publish the mailbox list in the chain spec"

# --- the mailbox (plain loopback http, as suite 70 uses it) ----------------
mailbox_url="http://127.0.0.1:${mailbox_port}"
mailbox_log="$stack_dir/mailbox.log"
( "$stack_dir/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --ingress-declarations \
    --tls-listen "0.0.0.0:${tls_port}" --tls-cert "$certs/tls.crt" --tls-key "$certs/tls.key" \
    --lease-records --lease-mailbox-id "$mailbox_url" --lease-dev-http --endpoint-records ) >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "$mailbox_url/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"

# --- the pull-mode Agent (the default mode), with a per-run zone -----------
agent_dir="$(mktemp -d)"
agent_zone="e2e-${e2e_tag}-$(unique_suffix)"
E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$agent_zone" \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "$mailbox_url" >/dev/null \
  || fail "the pull Agent did not start"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account did not print 64 hex"
# The lease names this suite's loopback mailbox as its delivery locator. On-chain locators must be
# public unless the dev opt-in is set (chain.allow_non_public_locators_dev, default false, never for
# production). Set it for this suite's Agent only, then restart that Agent to read it (as suite 76 does).
sed -i '/^  allow_non_public_locators_dev:/d' "$agent_dir/config.yaml"
sed -i '/^chain:/a\  allow_non_public_locators_dev: true' "$agent_dir/config.yaml"
grep -q "^  allow_non_public_locators_dev: true$" "$agent_dir/config.yaml" \
  || fail "config.yaml: the dev locator opt-in was not written for this suite's Agent"
# The Agent publishes its signed lease records (agent.lease_records in config.yaml and --lease-records,
# both needed) and listens for the ingress relay on a socket in the relay's folder (AW12). The Agent
# runs as an ordinary user (this caller); its folder is owned by that user with the relay's group and
# mode 2710. The relay runs as its own user, which is neither root nor the Agent's (lib/relay-user.sh).
relay_user=ingressrelay
relay_user_setup "$relay_user" || fail "could not create the relay's own user"
relay_uid="$(id -u "$relay_user")"
agent_uid="$(id -u)"
relay_dir="/run/e2e-${e2e_tag}-relay-$$"
relay_folder_make "$relay_dir" "$relay_user" || fail "could not set the relay folder"
register_cleanup "relay_folder_remove \"$relay_dir\""
relay_socket="$relay_dir/agent.sock"
relay_bin_dir="/tmp/e2e-${e2e_tag}-relay-bin-$$"
mkdir -p "$relay_bin_dir" && (cd "$repo_root/control-plane" && go build -o "$relay_bin_dir/ingressrelay" ./cmd/ingressrelay) \
  && chmod 0755 "$relay_bin_dir" "$relay_bin_dir/ingressrelay" || fail "could not build the relay"
register_cleanup "rm -rf \"$relay_bin_dir\""
sed -i '/^  lease_records:/d' "$agent_dir/config.yaml"
sed -i '/^agent:/a\  lease_records: true' "$agent_dir/config.yaml"
grep -q "^  lease_records: true$" "$agent_dir/config.yaml" || fail "config.yaml: lease_records was not set"
restart_pull_agent() {
  local pid
  pid="$(cat "$agent_dir/agent.pid" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true
  rm -f "$relay_socket"
  eval "$(agent_server_tls_env)"
  ( cd "$agent_dir" || exit 1
    exec >>"$stack_dir/agent-start.log" 2>&1
    exec env \
      OPENINFRA_AGENT_INGRESS_PORT_RANGE="${ingress_range:-${relay_port}-${relay_port}}" \
      OPENINFRA_AGENT_INGRESS_PUBLIC_IP=127.0.0.1 \
      OPENINFRA_AGENT_INGRESS_RELAY_SOCKET="$relay_socket" \
      OPENINFRA_AGENT_INGRESS_RELAY_UID="$relay_uid" \
      "$E2E_BIN_DIR/agent-cli" start --lease-records
  ) &
  echo "$!" >"$agent_dir/agent.pid"
  register_cleanup "kill $! >/dev/null 2>&1 || true"
}
restart_pull_agent
wait_until 60 1 "the Agent's relay socket" test -S "$relay_socket" || {
  # Say why: the folder the Agent binds in (owner, group, mode), the Agent's process, and its own logs.
  log "relay folder $relay_dir: owner:group mode $(stat -c '%U:%G %a' "$relay_dir" 2>&1)"
  log "the Agent's process: $(ps -o user=,group=,args= -p "$(cat "$agent_dir/agent.pid" 2>/dev/null)" 2>/dev/null | cut -c1-160)"
  log "the Agent's stdout and stderr (agent-start.log):"
  tail -n 40 "$stack_dir/agent-start.log" >&2 2>/dev/null || true
  log "the Agent's own log (start.log):"
  tail -n 40 "$agent_dir/start.log" >&2 2>/dev/null || true
  fail "the Agent did not open its relay socket (folder owner, group and mode are logged above)"
}
# The relay is a process of its own user, on the one published port of this lease (one relay, one lease).
# One relay serves the whole range when a suite sets one (ingress_range), else the one port.
if [[ -n "${ingress_range:-}" ]]; then relay_listen=(--listen-range "127.0.0.1:${ingress_range}"); else relay_listen=(--listen "127.0.0.1:${relay_port}"); fi
( relay_as "$relay_user" "$relay_bin_dir/ingressrelay" "${relay_listen[@]}" \
    --agent-socket "$relay_socket" --agent-uid "$agent_uid" ) >"$stack_dir/relay.log" 2>&1 &
relay_pid=$!
register_cleanup "relay_root kill $relay_pid >/dev/null 2>&1 || true; wait $relay_pid 2>/dev/null || true"
wait_until 180 5 "the pull Agent's on-chain offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent's on-chain offer never landed"
log "pull Agent $agent_account is a scheduling candidate in zone $agent_zone"

# --- the tenant's wallet: it is the lease's consumer ------------------------
tenant_seed="$stack_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$stack_dir/tenantctl" account --wallet "$tenant_seed")"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print 64 hex"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite102-tenant" >/dev/null 2>&1 \
  || fail "could not fund the tenant"

# --- the lease: a replica group of one (ADR-038 Amendment 1), the gateway's route ----------
# The gateway routes by replica group (consumer, commitment), so the lease is the group's replica 0.
# The group's deposit is held per lease, but the Agent's payment terms need the lease's escrow funded too
# (as suite 70 does, and as the Agent refused replica 0 without it: "the lease has no escrow").
if [[ -n "${E2E_WORKLOAD_IMAGE:-}" ]]; then
  image="$E2E_WORKLOAD_IMAGE"
else
  docker pull -q nginxinc/nginx-unprivileged:alpine >/dev/null
  image="$(docker inspect --format='{{index .RepoDigests 0}}' nginxinc/nginx-unprivileged:alpine)"
fi
workload_id="$(uuidgen)"
group_out="$stack_dir/group.out"
set +e
"$stack_dir/tenantctl" schedule-group \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$image" --replicas 1 --workload-ids "$workload_id" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$agent_zone" --duration-blocks 20000 --wait-secs 120 >"$group_out" 2>&1
group_rc=$?
set -e
if [[ "$group_rc" != "0" ]]; then
  cat "$group_out" >&2
  fail "tenantctl schedule-group failed (rc=$group_rc)"
fi
commitment="$(sed -n 's/^commitment: *//p' "$group_out" | head -1)"
lease="$(sed -n 's/^lease: *replica 0 -> \([0-9]*\).*/\1/p' "$group_out" | head -1)"
provider="$(sed -n 's/^lease: *replica 0 -> [0-9]* (provider \([0-9a-f]*\)).*/\1/p' "$group_out" | head -1)"
[[ "$commitment" =~ ^[0-9a-f]{64}$ ]] || fail "schedule-group did not print a 32-byte commitment"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "schedule-group did not report replica 0's lease id"
[[ "$provider" == "$agent_account" ]] || fail "the replica landed on $provider, not on the pull Agent $agent_account"
log "replica group $commitment: lease $lease is on the pull Agent, consumer = the tenant's wallet"
"$stack_dir/tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
  --provider "$agent_account" --max-charge 300 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
  --schema 1 --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes >"$stack_dir/escrow.out" 2>&1 \
  || { cat "$stack_dir/escrow.out" >&2; fail "the tenant could not fund the escrow of lease $lease"; }
log "the tenant funded the escrow of lease $lease"

# The declaration needs an Active lease (the Agent deploys it and reports it on chain).
lease_is_active() { "$stack_dir/tenantctl" status --chain "$chain_rpc" --lease-id "$1" 2>/dev/null | grep -qE "state: +Active"; }
wait_until 300 5 "lease $lease to be Active (the pull Agent deployed it)" lease_is_active "$lease" \
  || { tail -n 40 "$agent_dir/start.log" >&2 2>/dev/null || true; fail "lease $lease never became Active"; }
log "lease $lease is Active"

# The workload must stay up: a container that exits at start is named here, not left to look like a
# mailbox or gateway problem later. The unprivileged nginx listens on 8080 (the container port).
workload_running() { [[ -n "$(docker ps -q --filter "name=openinfra-$workload_id" --filter status=running)" ]]; }
wait_until 30 2 "the workload container to be running" workload_running \
  || { echo "workload container last log line: $(docker logs --tail 1 "openinfra-$workload_id" 2>&1 | tail -n 1)" >&2; fail "the workload container exited at start (see its last log line)"; }
log "the workload container is running"

