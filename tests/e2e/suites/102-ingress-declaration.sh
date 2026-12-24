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
# Steps 7 to 9 (the HTTP request through the gateway, its checks, and the request after the withdrawal,
# which must be refused) are written but gated by SUITE_102_REQUEST=1. They stay off until the Agent's
# side of the last hop (the Agent's listening side and its per-line relay, ADR-069 Amendment 5) is on
# the stack, so a plain run stops after step 6 and says so.
#
# Units: a declaration's expiry is a block number. The relay line the Agent receives carries its
# not_after in Unix seconds, which is a different number; do not pass the block number there.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up blockchain-node
ensure_shared_binaries
ensure_chainverify_tool

stack_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$stack_dir\""
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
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
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"

# --- the mailbox (plain loopback http, as suite 70 uses it) ----------------
mailbox_port=28083
mailbox_url="http://127.0.0.1:${mailbox_port}"
mailbox_log="$stack_dir/mailbox.log"
( "$stack_dir/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --ingress-declarations ) >"$mailbox_log" 2>&1 &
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
agent_port=50131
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
restart_pull_agent() {
  local pid
  pid="$(cat "$agent_dir/agent.pid" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true
  eval "$(agent_server_tls_env)"
  ( cd "$agent_dir" || exit 1
    exec "$E2E_BIN_DIR/agent-cli" start >>"$agent_dir/start.log" 2>&1
  ) &
  echo "$!" >"$agent_dir/agent.pid"
  register_cleanup "kill $! >/dev/null 2>&1 || true"
}
restart_pull_agent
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
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite102-tenant" >/dev/null 2>&1 \
  || fail "could not fund the tenant"

# --- the lease: tenantctl submit, pinned by digest --------------------------
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
submit_out="$stack_dir/submit.out"
set +e
"$stack_dir/tenantctl" submit \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$image" --workload-id "$(uuidgen)" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone" --duration-blocks 20000 --wait-secs 120 >"$submit_out" 2>&1
submit_rc=$?
set -e
if [[ "$submit_rc" != "0" ]]; then
  cat "$submit_out" >&2
  fail "tenantctl submit failed (rc=$submit_rc)"
fi
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
provider="$(sed -n 's/^provider: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || fail "tenantctl did not report a lease id"
[[ "$provider" == "$agent_account" ]] || fail "the lease landed on $provider, not on the pull Agent $agent_account"
log "lease $lease is on the pull Agent, consumer = the tenant's wallet"

# The Agent asks for payment terms, so it refuses the lease until the tenant funds its escrow
# (as suite 70 does); then it takes the delivery on a later scan and deploys.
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

# --- the gateway: its account and transport key, registered, then running ---
gw_dir="$stack_dir/gw"
mkdir -p "$gw_dir"
openssl genpkey -algorithm ed25519 -out "$gw_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw_dir/transport.pem" 2>/dev/null
gw_account="$(openssl pkey -in "$gw_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw_dir/transport-public.bin"
openssl pkey -in "$gw_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw_account:suite102-gateway" >/dev/null 2>&1 \
  || fail "could not fund the gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw_dir/gw-key.pem" "$gw_dir/transport-public.bin" "127.0.0.1:28190" \
  || fail "the gateway did not register"

intake_port=28190
commitment="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
gateway_log="$stack_dir/gateway.log"
"$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw_account" --transport-key "$gw_dir/transport.seed" \
  --consumer "$tenant_account" --commitment "$commitment" \
  --intake "127.0.0.1:${intake_port}" --listen 127.0.0.1:28191 --sni-listen 127.0.0.1:28192 \
  --mailbox "$mailbox_url" --dev-loopback >"$gateway_log" 2>&1 &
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

# --- step 5: the withdrawal (a later revision whose expiry is the finalized head)
withdraw_out="$(ingress withdraw --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$tenant_state" --genesis "$genesis" \
  --gateway "$gw_account")" || fail "withdraw was refused: $withdraw_out"
grep -qE "gateway intake answered (204|202)" <<<"$withdraw_out" || fail "withdraw: the gateway did not record the withdrawal: $withdraw_out"
log "withdraw: $(grep 'gateway intake answered' <<<"$withdraw_out")"

# --- step 6: another wallet is not the lease's consumer ---------------------
other_seed="$stack_dir/other.key"
head -c 32 /dev/urandom >"$other_seed" && chmod 600 "$other_seed"
other_state="$stack_dir/other-state.json"
other_out="$(ingress declare --wallet "$other_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$other_state" --genesis "$genesis" \
  --gateway "$gw_account" --label shop --port 8080 --expiry "$expiry")" \
  && fail "a declaration by another wallet was accepted: $other_out"
log "a declaration by another wallet for lease $lease: refused"

# --- steps 7 to 9: the request through the gateway (gated; not yet run) -----
# Needs the Agent's side of the last hop: the Agent listens on its public port, answers the
# gateway's opening and checks, and the relay (control-plane/cmd/ingressrelay) holds one line per
# gateway on the port the Agent gives. Enable with SUITE_102_REQUEST=1 once that is on the stack.
if [[ "${SUITE_102_REQUEST:-0}" != "1" ]]; then
  log "suite 102: steps 1 to 6 passed on lease $lease; steps 7 to 9 (request, checks, refusal after withdrawal) are not enabled (SUITE_102_REQUEST=1)"
  exit 0
fi

suffix="$(jq -r '.suffix // empty' "$tenant_state" 2>/dev/null || true)"
[[ -n "$suffix" ]] || fail "the tenant's record names no route suffix"
route_host="shop.${suffix}"

# 7. the request, through the gateway's plain listener, reaches the container (200)
body="$stack_dir/response.body"
code="$(curl -s -o "$body" -w '%{http_code}' -H "Host: ${route_host}" "http://127.0.0.1:28191/" || true)"
[[ "$code" == "200" ]] || { tail -n 40 "$gateway_log" >&2; fail "the request through the gateway answered $code, not 200"; }
log "request: $route_host answered 200 through the gateway"

# 8. the checks: the container's own answer is the body, and the gateway logged the opening
grep -q . "$body" || fail "the request answered 200 with an empty body"
grep -q "opened" "$gateway_log" || fail "the gateway log shows no opening to the Agent"
log "checks: the body came from the container and the gateway opened the Agent"

# 9. after the withdrawal the same request is refused: no 200 once the route is gone
withdrawn_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${route_host}" "http://127.0.0.1:28191/" || true)"
[[ "$withdrawn_code" != "200" ]] || fail "the request still reached the container after the withdrawal"
log "after the withdrawal the request is refused ($withdrawn_code)"

log "suite 102: steps 1 to 9 passed on lease $lease"
