#!/usr/bin/env bash
# Suite 102: the tenant's ingress declaration (ADR-069 Amendment 5, section 3a), run for real on the
# native Compose stack up to the declaration, and written through to the request, so that only the
# Agent's side of the last hop has to be plugged in:
#   1. the tenant's wallet submits a workload (no Control Plane in the path); a PULL-mode Agent deploys it;
#   2. a real gateway runs with --consumer set to the tenant's account, its intake is loopback;
#   3. the tenant declares the route through the lease's mailbox slot, then the gateway's intake gets
#      the same signed declaration (the mailbox write and the intake step are both played for real);
#   4. the slot shows the declaration, and the intake answers 202/204;
#   5. the tenant withdraws it (a later revision whose expiry is the finalized head);
#   6. another wallet is not the lease's consumer: its declaration for the same lease is refused.
#
# Steps 7 to 9 run the HTTP request through the gateway, its checks, and the request after the
# withdrawal, which must be refused. Every refusal is recognised by its own cause, not by "not 200".
#
# Units: a declaration's expiry is a block number. The relay line the Agent receives carries its
# not_after in Unix seconds, which is a different number; do not pass the block number there.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
. "$repo_root/tests/e2e/lib/common.sh"
. "$repo_root/tests/e2e/lib/relay-user.sh"

require_stack_up blockchain-node

# Refuse to run on a stack that is not an e2e stack: Florian's own stack is Compose project
# "openinfra" and must not be touched by a suite. The project is read from the blockchain-node
# container that publishes the RPC port this run uses. Allowed: "openinfra-e2e", or
# "openinfra-<offset>" for a non-zero OPENINFRA_PORT_OFFSET, or the name in E2E_ALLOWED_PROJECT.
# A CI runner (GITHUB_ACTIONS set) runs its own stack and is always allowed.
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
  local out=/tmp/e2e-logs/102-ingress-declaration-last f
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
zone="e2e-102-$(unique_suffix)"
E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone" \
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
relay_dir="/run/e2e-102-relay-$$"
relay_folder_make "$relay_dir" "$relay_user" || fail "could not set the relay folder"
register_cleanup "relay_folder_remove \"$relay_dir\""
relay_socket="$relay_dir/agent.sock"
relay_bin_dir="/tmp/e2e-102-relay-bin-$$"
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
      OPENINFRA_AGENT_INGRESS_PORT_RANGE="${relay_port}-${relay_port}" \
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
( relay_as "$relay_user" "$relay_bin_dir/ingressrelay" --listen "127.0.0.1:${relay_port}" \
    --agent-socket "$relay_socket" --agent-uid "$agent_uid" ) >"$stack_dir/relay.log" 2>&1 &
relay_pid=$!
register_cleanup "relay_root kill $relay_pid >/dev/null 2>&1 || true; wait $relay_pid 2>/dev/null || true"
wait_until 180 5 "the pull Agent's on-chain offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent's on-chain offer never landed"
log "pull Agent $agent_account is a scheduling candidate in zone $zone"

# --- the tenant's wallet: it is the lease's consumer ------------------------
tenant_seed="$stack_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$stack_dir/tenantctl" account --wallet "$tenant_seed")"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print 64 hex"
# The tenant needs money for its escrow: suite 108 funds its tenant the same way (250000).
FUND_AMOUNT=250000 SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite102-tenant" >/dev/null 2>&1 \
  || fail "could not fund the tenant"

# --- the lease: a replica group of one (ADR-038 Amendment 1), the gateway's route ----------
# The gateway routes by replica group (consumer, commitment), so the lease is the group's replica 0.
# The group's deposit is held per lease, but the Agent's payment terms need the lease's escrow funded too
# (as suite 70 does, and as the Agent refused replica 0 without it: "the lease has no escrow").
docker pull -q nginxinc/nginx-unprivileged:alpine >/dev/null
image="$(docker inspect --format='{{index .RepoDigests 0}}' nginxinc/nginx-unprivileged:alpine)"
workload_id="$(uuidgen)"
group_out="$stack_dir/group.out"
set +e
"$stack_dir/tenantctl" schedule-group \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$image" --replicas 1 --workload-ids "$workload_id" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone" --duration-blocks 20000 --wait-secs 120 >"$group_out" 2>&1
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
  --provider "$agent_account" --max-charge 200000 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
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

# --- the gateway: its account and transport key, registered, then running ---
gw_dir="$stack_dir/gw"
mkdir -p "$gw_dir"
openssl genpkey -algorithm ed25519 -out "$gw_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw_dir/transport.pem" 2>/dev/null
gw_account="$(openssl pkey -in "$gw_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw_dir/transport-public.bin"
openssl pkey -in "$gw_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw_dir/transport.seed"
chmod 600 "$gw_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw_account:suite102-gateway" >/dev/null 2>&1 \
  || fail "could not fund the gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw_dir/gw-key.pem" "$gw_dir/transport-public.bin" "127.0.0.1:28190" \
  || fail "the gateway did not register"

gateway_log="$stack_dir/gateway.log"
"$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw_account" --transport-key "$gw_dir/transport.seed" \
  --consumer "$tenant_account" --commitment "$commitment" \
  --intake "127.0.0.1:${intake_port}" --listen 127.0.0.1:${gateway_port} --sni-listen 127.0.0.1:${gateway_sni_port} \
  --mailbox "$mailbox_url" --dev-loopback --statement-pins "$stack_dir/statement-pins.json" >"$gateway_log" 2>&1 &
gateway_pid=$!
register_cleanup "kill $gateway_pid >/dev/null 2>&1 || true; wait $gateway_pid 2>/dev/null || true"
wait_until 60 1 "the gateway's intake listens" bash -c "exec 3<>/dev/tcp/127.0.0.1/${intake_port}" \
  || { tail -n 40 "$gateway_log" >&2; fail "the gateway's intake did not start"; }

# --- the declarations (steps 1 to 6) ----------------------------------------
genesis="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' | tr -d '"' | sed 's/^0x//')"
head_number="$(finalized_head_number)"
expiry=$((head_number + 600))      # a block number, at most one day (28800 blocks) past the head
tenant_state="$stack_dir/tenant-state.json"  # the tenant's record of its slots; it holds no key
intake_url="http://127.0.0.1:${intake_port}"
ingress() { "$stack_dir/tenantctl" ingress "$@" 2>&1; }

declare_out="$(ingress declare --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$tenant_state" --genesis "$genesis" \
  --gateway "$gw_account" --label shop --port 8080 --expiry "$expiry")" \
  || fail "declare was not accepted: $declare_out"
grep -qE "gateway intake answered (204|202)" <<<"$declare_out" || fail "declare: unexpected answer: $declare_out"
log "declare: $(grep 'gateway intake answered' <<<"$declare_out")"

slots_out="$(ingress show --mailbox "$mailbox_url" --lease "$lease" --state "$tenant_state")" \
  || fail "show refused the slots the mailbox holds: $slots_out"
grep -q "$gw_account" <<<"$slots_out" || fail "show: the slot does not name the gateway: $slots_out"
log "show: the mailbox slot holds the declaration for gateway $gw_account"

# The tenant's record keeps the signed declaration of each slot, in the file form that `show --file` reads. The
# offline check verifies that file with no chain and no mailbox, and prints its label and lease.
decl_file="$stack_dir/declaration.json"
python3 -I -c '
import json, sys
state = json.load(open(sys.argv[1]))
for rec in state.get("slots", {}).values():
    if rec.get("gateway", "").lower() == sys.argv[2].lower() and rec.get("declaration"):
        with open(sys.argv[3], "w") as f:
            json.dump(rec["declaration"], f)
        break
else:
    sys.exit(1)
' "$tenant_state" "$gw_account" "$decl_file" || fail "the tenant's record holds no declaration for gateway $gw_account"
show_file_out="$(ingress show --file "$decl_file")" || fail "show --file refused the declaration the tenant signed: $show_file_out"
grep -q "label:    shop" <<<"$show_file_out" && grep -q "lease:    $lease" <<<"$show_file_out" \
  || fail "show --file printed other fields: $show_file_out"
log "show --file: the declaration verifies offline (label shop, lease $lease)"

# The Agent publishes the lease's record once the relay serves the lease (its slot read and publication
# take up to about 40 s). Wait on that condition: the record held by the mailbox, not a fixed sleep.
# The record route answers only a registered gateway's signed read (ADR-069 Amendment 3), so an unsigned
# GET cannot prove the record. The mailbox logs "lease endpoint record stored" when it accepts a PUT.
record_is_held() { grep -q "lease endpoint record stored lease_id=$1 " "$mailbox_log"; }
wait_until 90 2 "the mailbox to hold lease $lease's endpoint record" record_is_held "$lease" \
  || { grep -E "ingress|relay|lease record|a line is set|nothing listens" "$stack_dir/agent-start.log" | tail -n 20 >&2; fail "the mailbox never held lease $lease's record"; }
log "the mailbox holds lease $lease's record"
echo "PROOF record_held lease=$lease"
echo "PROOF agent: $(grep -E 'a line is set|nothing listens|lease record' "$stack_dir/agent-start.log" | tail -n 2 | tr '\n' ' ')"

# --- steps 7 and 8: the request through the gateway reaches the container, and the checks -------
# The plain listener routes to the live route of the group (the lease's route, no host name needed).
body="$stack_dir/response.body"
# The gateway routes once its next refresh reads the held record (about 10 s): wait on the 200 itself.
route_answers_200() { [[ "$(curl -s -o "$body" -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)" == "200" ]]; }
wait_until 90 3 "the gateway to route the request to the container" route_answers_200 || true
code="$(curl -s -o "$body" -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)"
if [[ "$code" != "200" ]]; then
  tail -n 60 "$gateway_log" >&2; tail -n 40 "$stack_dir/relay.log" >&2; tail -n 60 "$agent_dir/start.log" >&2
  fail "the request through the gateway answered $code, not 200"
fi
grep -qi "nginx" "$body" || fail "the request answered 200 but the body is not the container's page"
grep -q "gateway" "$gateway_log" || true
log "request 1 through the gateway: HTTP 200, body from the container ($(grep -oi '<title>[^<]*' "$body" | head -1))"
echo "PROOF request=200 body_title=$(grep -oi '<title>[^<]*' "$body" | head -1)"
# Pin check (ADR-069 CF7, CF11): the statement pin the gateway wrote holds the same composite-key fingerprint
# that the Agent logged for the signed lease record. Both come from the same key; neither is trusted alone.
pinned_fp="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["pins"][0]["fingerprint_hex"] if d.get("pins") else "")' "$stack_dir/statement-pins.json" 2>/dev/null || true)"
record_fp="$(grep -o 'lease record key fingerprint.*' "$stack_dir/agent-start.log" | grep -o 'fingerprint=[0-9a-f]*' | tail -n 1 | cut -d= -f2)"
echo "PROOF pin_fingerprint=$pinned_fp record_fingerprint=$record_fp"
[[ -n "$pinned_fp" && "$pinned_fp" == "$record_fp" ]] || fail "the gateway's pin ($pinned_fp) does not hold the fingerprint of the signed lease record ($record_fp)"
echo "PROOF gateway_route: $(grep -E 'routed to provider|statement key pinned' "$stack_dir/gateway.log" | tail -n 2 | tr '\n' ' ')"
echo "PROOF gateway_log: $(grep -iE 'open|route|target' "$gateway_log" | tail -n 3 | tr '\n' ' ')"
echo "PROOF relay_log: $(tail -n 3 "$stack_dir/relay.log" | tr '\n' ' ')"

# --- step 5: the withdrawal (a later revision whose expiry is the finalized head)
withdraw_out="$(ingress withdraw --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$tenant_state" --genesis "$genesis" \
  --gateway "$gw_account")" || fail "withdraw was refused: $withdraw_out"
grep -qE "gateway intake answered (204|202)" <<<"$withdraw_out" || fail "withdraw: the gateway did not record the withdrawal: $withdraw_out"
log "withdraw: $(grep 'gateway intake answered' <<<"$withdraw_out")"

# --- step 9: after the withdrawal the same request is refused (no 200) ------
sleep 5
# The gateway cuts the route once a finalized block and its refresh have seen the withdrawal (ADR-069
# Amendment 3: within 2 finalized blocks and one refresh): wait on the refusal itself, not a fixed sleep.
# The gateway's own answer for a lease with no route: it closes the connection without an HTTP answer
# (curl prints 000) and logs "no routable replica". Both are checked, and the process must still be
# alive, so a gateway that died cannot pass as a refusal.
# One line per minute and reason (CF23): a refusal counts as its line or as the minute's count.
no_route_count() {
  local lines counts
  lines="$(grep -c 'connection closed, no routable replica' "$gateway_log" 2>/dev/null || true)"
  counts="$(grep -c 'more no-replica refusals' "$gateway_log" 2>/dev/null || true)"
  echo $((lines + counts))
}
no_route_before="$(no_route_count)"
route_no_route() {
  curl -s -o /dev/null --max-time 20 "http://127.0.0.1:${gateway_port}/" || true
  [[ "$(no_route_count)" -gt "$no_route_before" ]]
}
wait_until 150 5 "the gateway to log no route after the withdrawal" route_no_route \
  || fail "the gateway did not log 'no routable replica' after the withdrawal"
withdrawn_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)"
[[ "$withdrawn_code" == "000" ]] || fail "after the withdrawal the gateway answered $withdrawn_code, not a closed connection (000)"
kill -0 "$gateway_pid" 2>/dev/null || fail "the gateway process is not alive after the withdrawal"
log "after the withdrawal the gateway closed the connection (000), logged no route, and is alive"

# --- step 6: another wallet is not the lease's consumer ---------------------
other_seed="$stack_dir/other.key"
head -c 32 /dev/urandom >"$other_seed" && chmod 600 "$other_seed"
other_state="$stack_dir/other-state.json"
# The gateway writes one line per refusal reason and minute and counts the rest; the count is
# written when the minute ends (CF23). A refusal is therefore seen as its own line or in that count.
# The gateway's reason, as caller.go words it (ADR-069: the key in force for the lease's consumer). The Go test
# TestSuite102RefusalReasonIsTheGatewaysOwn keeps this text equal to the gateway's.
consumer_reason="the key is not the key in force for the lease's consumer"
consumer_refusals() {
  local lines counts
  lines="$(grep -c "intake refused a declaration for lease $lease: $consumer_reason" "$gateway_log" || true)"
  counts="$(grep -c "more $consumer_reason refusals" "$gateway_log" || true)"
  echo $((lines + counts))
}
# Barrier 1: tenantctl's own consumer check refuses the other wallet, and sends nothing.
other_refusals_before="$(consumer_refusals)"
other_out="$(ingress declare --wallet "$other_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$other_state" --genesis "$genesis" \
  --gateway "$gw_account" --label shop --port 8080 --expiry "$expiry")" \
  && fail "a declaration by another wallet was accepted: $other_out"
grep -qF "the wallet is not this lease's consumer: nothing is sent" <<<"$other_out" \
  || fail "tenantctl did not refuse the other wallet on its own check: $other_out"
log "tenantctl refused the other wallet's declaration for lease $lease before sending anything"

# Barrier 2: the gateway's own consumer check. The suite's helper (a Go test in tenantctl, which
# suite102_intake_test.go defines) signs the declaration as tenantctl does and posts it straight to
# the intake. The control goes first: the real consumer's signed request with revision 1, which the
# withdrawal has already passed. It must be refused for the revision, not the consumer, so a
# well-formed request is shown to reach the revision check before the other wallet's request is judged.
suite102_intake() { # $1 wallet, $2 revision, $3 the status the intake must answer
  (cd "$repo_root/control-plane" && SUITE102_WALLET="$1" SUITE102_INTAKE="$intake_url" \
    SUITE102_LEASE="$lease" SUITE102_REVISION="$2" SUITE102_EXPIRY="$expiry" \
    SUITE102_GATEWAY="$gw_account" SUITE102_GENESIS="$genesis" SUITE102_WANT="$3" \
    go test ./cmd/tenantctl -run '^TestSuite102Intake$' -count=1 -v)
}
revision_refusals() {
  local lines counts
  lines="$(grep -cF "intake refused a declaration for lease $lease: revision is not newer than the last recorded" "$gateway_log" || true)"
  counts="$(grep -cF "more revision is not newer than the last recorded, or the store is broken refusals" "$gateway_log" || true)"
  echo $((lines + counts))
}
control_revisions_before="$(revision_refusals)"
control_out="$(suite102_intake "$tenant_seed" 1 409 2>&1)" \
  || fail "the consumer's own signed control (revision 1) was not answered 409 by the intake: $control_out"
revision_refusal_logged() { [[ "$(revision_refusals)" -gt "$control_revisions_before" ]]; }
wait_until 90 5 "the gateway to log the revision refusal of the control for lease $lease" revision_refusal_logged \
  || fail "the control was refused, but the gateway did not log a revision refusal for lease $lease: $control_out"
log "control: the consumer's signed request was refused as a stale revision, so it is well formed"

# The other wallet, signed and sent straight to the intake: the gateway's consumer check refuses it.
other_refusals_before="$(consumer_refusals)"
other_intake_out="$(suite102_intake "$other_seed" 2 409 2>&1)" \
  || fail "the intake did not answer 409 to the other wallet's signed declaration: $other_intake_out"
consumer_refusal_logged() { [[ "$(consumer_refusals)" -gt "$other_refusals_before" ]]; }
wait_until 90 5 "the gateway to log the consumer refusal for lease $lease" consumer_refusal_logged \
  || fail "the gateway did not log the consumer refusal for lease $lease"
log "a declaration by another wallet for lease $lease: refused by the gateway's consumer check (409)"

log "suite 102: steps 1 to 9 passed on lease $lease"
