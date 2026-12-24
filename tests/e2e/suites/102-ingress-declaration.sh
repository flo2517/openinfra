#!/usr/bin/env bash
# Suite 83: check 7 of the gateway suite (ADR-069 Amendment 2 §2). A real tenant path:
#   1. the tenant's wallet submits a workload with tenantctl (no Control Plane in the path), so the
#      wallet is the lease's consumer; a PULL-mode Agent (the default mode) deploys it, as suite 70 does;
#   2. a real gateway runs with --consumer set to the tenant's account, and its intake is loopback;
#   3. the tenant runs `tenantctl ingress declare`, `show`, and `withdraw` against that intake;
#   4. a declaration signed by another wallet for the same lease is refused.
# The gateway's account and transport key are made for this run and registered on the chain.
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
mailbox_log="$stack_dir/mailbox.log"
( "$stack_dir/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"

# --- the pull-mode Agent (the default mode), with a per-run zone -----------
agent_dir="$(mktemp -d)"
agent_port=50131
zone="e2e-83-$(unique_suffix)"
E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone" \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}" >/dev/null \
  || fail "the pull Agent did not start"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account did not print 64 hex"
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
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite83-tenant" >/dev/null 2>&1 \
  || fail "could not fund the tenant"

# --- the lease: tenantctl submit, pinned by digest --------------------------
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
submit_out="$stack_dir/submit.out"
set +e
"$stack_dir/tenantctl" submit \
  --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "http://127.0.0.1:${mailbox_port}" \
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

# --- the gateway: its account and transport key, registered, then running ---
gw_dir="$stack_dir/gw"
mkdir -p "$gw_dir"
openssl genpkey -algorithm ed25519 -out "$gw_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw_dir/transport.pem" 2>/dev/null
gw_account="$(openssl pkey -in "$gw_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw_dir/transport-public.bin"
openssl pkey -in "$gw_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw_account:suite83-gateway" >/dev/null 2>&1 \
  || fail "could not fund the gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw_dir/gw-key.pem" "$gw_dir/transport-public.bin" "127.0.0.1:28190" \
  || fail "the gateway did not register"

intake_port=28190
commitment="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
gateway_log="$stack_dir/gateway.log"
"$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw_account" --transport-key "$gw_dir/transport.seed" \
  --consumer "$tenant_account" --commitment "$commitment" \
  --intake "127.0.0.1:${intake_port}" --listen 127.0.0.1:28191 --sni-listen 127.0.0.1:28192 \
  --mailbox "http://127.0.0.1:${mailbox_port}" --dev-loopback >"$gateway_log" 2>&1 &
gateway_pid=$!
register_cleanup "kill $gateway_pid >/dev/null 2>&1 || true; wait $gateway_pid 2>/dev/null || true"
wait_until 60 1 "the gateway's intake listens" bash -c "exec 3<>/dev/tcp/127.0.0.1/${intake_port}" \
  || { tail -n 40 "$gateway_log" >&2; fail "the gateway's intake did not start"; }

# --- the declarations --------------------------------------------------------
genesis="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' | tr -d '"' | sed 's/^0x//')"
head_number="$(finalized_head_number)"
expiry=$((head_number + 600))
decl="$stack_dir/decl.json"
ingress() { "$stack_dir/tenantctl" ingress "$@" 2>&1; }

declare_out="$(ingress declare --wallet "$tenant_seed" --intake "http://127.0.0.1:${intake_port}" --out "$decl" \
  --gateway "$gw_account" --genesis "$genesis" --lease "$lease" --label shop --port 8080 \
  --revision 1 --expiry "$expiry")" || fail "declare was not accepted: $declare_out"
grep -qE "gateway answered (204|202)" <<<"$declare_out" || fail "declare: unexpected answer: $declare_out"
log "declare: $(grep 'gateway answered' <<<"$declare_out")"

show_out="$(ingress show --file "$decl")" || fail "show refused the declaration the tenant just signed: $show_out"
grep -q "label:    shop" <<<"$show_out" && grep -q "lease:    $lease" <<<"$show_out" || fail "show printed other fields: $show_out"
log "show: the declaration verifies offline"

withdraw_out="$(ingress withdraw --wallet "$tenant_seed" --intake "http://127.0.0.1:${intake_port}" --from "$decl" \
  --out "$stack_dir/withdraw.json" --revision 2 --expiry "$head_number")" || fail "withdraw was refused: $withdraw_out"
grep -q "gateway answered 202" <<<"$withdraw_out" || fail "withdraw: the gateway did not record the withdrawal: $withdraw_out"
log "withdraw: $(grep 'gateway answered' <<<"$withdraw_out")"

# Another wallet is not the lease's consumer: the same lease, another key, is refused.
other_seed="$stack_dir/other.key"
head -c 32 /dev/urandom >"$other_seed" && chmod 600 "$other_seed"
other_out="$(ingress declare --wallet "$other_seed" --intake "http://127.0.0.1:${intake_port}" --out "$stack_dir/other.json" \
  --gateway "$gw_account" --genesis "$genesis" --lease "$lease" --label shop --port 8080 \
  --revision 1 --expiry "$expiry")" && fail "a declaration by another wallet was accepted: $other_out"
grep -q "gateway answered 409" <<<"$other_out" || fail "the other wallet's declaration was not refused as 409: $other_out"
log "a declaration by another wallet for lease $lease: refused (409)"

log "suite 102: check 7 (declare, show, withdraw, refusal) passed on lease $lease"
