#!/usr/bin/env bash
# Suite 114: a lease the Agent refuses (image layers off) stays pending, and the customer gets its
# deposit and escrow back by the stop that status printed (ADR-077; the layers customer path).
#
# One pull Agent starts with the image layers explicitly off, so it refuses a workload that names a
# layer. The tenant submits that workload and funds its escrow. Then:
#   1. the lease is not deployed and its state is Created;
#   2. `tenantctl status` prints the advice: the stop command and the block it is free from;
#   3. the finalized head reaches that block;
#   4. the stop command, copied exactly from status, runs and cancels the lease;
#   5. the accounts balance exactly: the reserved balance held for the deposit and the escrow is
#      back to what it was before the submit, the escrow record says Refunded, the only
#      difference in the free balance is the stop's own fee, and the provider's balance does not rise.
#
# The amounts are measured, not assumed: the deposit is the reserved increase at the submit, the
# escrow is the reserved increase at the fund (it must equal the max charge), and the stop must
# release exactly their sum. The stop's fee is the rest of the free-balance change, which must be
# no more than FEE_BUDGET_UNITS.
# Needs the Compose stack (`make dev-up`) and the native replay recipe; not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

FEE_BUDGET_UNITS="${FEE_BUDGET_UNITS:-100}"
MAX_CHARGE=300  # the dev tenant holds about 1100 free (fund-dev-providers gives a provider float); above the fee budget, so a lost escrow cannot pass as a fee

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
ensure_chainverify_tool

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# The Compose providers step aside, so the one pull Agent is the only candidate.
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

# The finalized head, as a decimal block number.
finalized_block() {
  local hash number
  hash="$(curl -s -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$chain_rpc" \
    | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')"
  number="$(curl -s -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$hash\"]}" "$chain_rpc" \
    | sed -n 's/.*"number":"0x\([0-9a-f]*\)".*/\1/p')"
  [[ -n "$number" ]] || return 1
  printf '%d\n' "0x$number"
}

# The tenant's balances from `tenantctl account balance`: free and reserved, one per line.
balances() {
  "$tenantctl" account balance --wallet "$tenant_seed" --chain "$chain_rpc"
}
free_of() { balances | sed -n 's/^free: //p'; }
reserved_of() { balances | sed -n 's/^reserved: //p'; }

# refund_accounts_balance: the tenant's accounts after the stop, against what was held.
#   args: deposit escrow reserved_before_stop reserved_after_stop reserved_at_start free_before_stop free_after_stop fee_budget
# Passes only if the stop released exactly the deposit plus the escrow, the reserved balance is back to
# where it was before the submit, and the stop's own fee (what the free balance lost beyond the
# release) is within the budget. Returns 1 with a reason otherwise.
refund_accounts_balance() {
  local deposit="$1" escrow="$2" reserved_before_stop="$3" reserved_after_stop="$4" reserved_at_start="$5"
  local free_before_stop="$6" free_after_stop="$7" budget="$8"
  local released=$(( reserved_before_stop - reserved_after_stop ))
  if (( released != deposit + escrow )); then
    echo "the stop released $released, not the deposit $deposit plus the escrow $escrow"; return 1
  fi
  if (( reserved_after_stop != reserved_at_start )); then
    echo "the reserved balance is $reserved_after_stop, not back to $reserved_at_start"; return 1
  fi
  local fee=$(( released - (free_after_stop - free_before_stop) ))
  if (( fee < 0 || fee > budget )); then
    echo "the stop's fee is $fee, outside 0..$budget"; return 1
  fi
  return 0
}

# --- the mailbox and the chain spec -------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
mailbox_port=28114
"$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 --image-layers \
  >"$test_dir/mailbox.log" 2>&1 &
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
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $test_dir/mailbox.log)"

# --- the tenant: a throwaway wallet, funded -----------------------------------------------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite114-tenant" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the tenant"
reserved_before="$(reserved_of)"
[[ "$reserved_before" =~ ^[0-9]+$ ]] || fail "no reserved balance for the tenant"

# --- the pull Agent, with the image layers explicitly off ---------------------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50310
zone_114="e2e-114-$(date +%s)-$RANDOM"
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=false
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_114" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" \
  "http://127.0.0.1:${mailbox_port}")" || fail "pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the pull Agent"
log "the pull Agent's account is $agent_account (the one the offer is read for)"
if ! wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account"; then
  log "chainverify offer output for that account:"
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" 2>&1 | tail -n 20 || true
  log "the Agent's own offer lines:"
  grep -E "offer|no offer|isolation probe" "$agent_dir/start.log" 2>/dev/null | tail -n 20 || true
  fail "the pull Agent has no on-chain offer for account $agent_account"
fi
log "the pull Agent is up as $provider_id with the layers off"

# --- 1. the workload names a layer; the Agent refuses it, so the lease stays pending ------------
manifest_digest="sha256:$(printf 'suite114 dummy manifest' | sha256sum | cut -d' ' -f1)"
submit_out="$test_dir/submit.out"
set +e
"$tenantctl" submit --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "registry.example/suite114/app@$manifest_digest" --image-layers "$manifest_digest" \
  --workload-id "$(uuidgen)" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone_114" --duration-blocks 20000 >"$submit_out" 2>&1
set -e
lease="$(sed -n 's/^lease: *//p' "$submit_out" | head -1)"
[[ "$lease" =~ ^[0-9]+$ ]] || { cat "$submit_out" >&2; fail "submit reported no lease"; }
provider_on_lease="$(sed -n 's/^provider: *//p' "$submit_out" | head -1)"
[[ "$provider_on_lease" =~ ^[0-9a-f]{64}$ ]] || fail "submit reported no provider"
# The deposit is held by schedule_workload in the block that schedules the lease, which can be
# a block after the submit returns: poll the finalized reserved balance for up to 60 s.
reserved_after_submit="$(reserved_of)"
for _ in $(seq 1 30); do
  (( reserved_after_submit > reserved_before )) && break
  sleep 2
  reserved_after_submit="$(reserved_of)"
done
deposit=$(( reserved_after_submit - reserved_before ))
if (( deposit <= 0 )); then
  log "submit output:"; cat "$submit_out" >&2 || true
  log "tenant balance now (raw):"; "$tenantctl" account balance --wallet "$tenant_seed" --chain "$chain_rpc" >&2 || true
  fail "the submit reserved no deposit (reserved $reserved_before -> $reserved_after_submit)"
fi

"$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
  --provider "$provider_on_lease" --max-charge "$MAX_CHARGE" \
  --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
  >"$test_dir/escrow.out" 2>&1 || { cat "$test_dir/escrow.out" >&2; fail "escrow fund failed"; }
reserved_after_fund="$(reserved_of)"
escrow_held=$(( reserved_after_fund - reserved_after_submit ))
(( escrow_held == MAX_CHARGE )) || fail "the escrow holds $escrow_held, not the max charge $MAX_CHARGE"
log "the deposit is $deposit and the escrow holds $escrow_held"

# The Agent must refuse THIS lease for its own reason: the layers source is off. A stopped Agent or
# a failed download would also leave the lease pending, so the reason is what is waited for.
wait_until 120 3 "the Agent's refusal of lease $lease: its image layers source is off" \
  grep -qE "lease_id=$lease.*image layers source is off|image layers source is off.*lease_id=$lease" "$agent_dir/start.log" \
  || fail "the Agent did not refuse lease $lease for its image layers source being off"
if grep -q "pull-path deploy succeeded" "$agent_dir/start.log"; then
  fail "the Agent deployed lease $lease although its image layers are off"
fi
status_out="$("$tenantctl" status --chain "$chain_rpc" --lease-id "$lease")" || fail "tenantctl status failed"
printf '%s\n' "$status_out" | grep -q '^state: *Created$' || { printf '%s\n' "$status_out" >&2; fail "lease $lease is not pending (Created)"; }
log "1. lease $lease stays pending: the Agent refused the layers and deployed nothing"

# --- 2. status prints the advice, and the stop command to run ------------------------------------
stop_cmd="$(printf '%s\n' "$status_out" | sed -n 's/.*`tenantctl stop \(.*\)`.*/\1/p' | head -1)"
free_block="$(printf '%s\n' "$status_out" | sed -n 's/.*from block \([0-9]*\) run `tenantctl stop.*/\1/p' | head -1)"
[[ -n "$stop_cmd" && "$free_block" =~ ^[0-9]+$ ]] || { printf '%s\n' "$status_out" >&2; fail "status printed no stop command and block"; }
log "2. status advice: the stop is free from block $free_block: tenantctl stop $stop_cmd"

# --- 3. wait for the finalized head to reach that block -----------------------------------------
export -f finalized_block
export chain_rpc
wait_until 900 15 "the finalized head to reach block $free_block" \
  bash -c "[[ \$(finalized_block) -ge $free_block ]]" || fail "the chain did not reach block $free_block"

# --- 4. run the stop exactly as status printed it -------------------------------------------------
free_before_stop="$(free_of)"
reserved_before_stop="$(reserved_of)"
provider_before="$("$tenantctl" account balance --account "$provider_on_lease" --chain "$chain_rpc" | sed -n 's/^free: //p')"
read -r -a stop_words <<< "${stop_cmd//<seed>/$tenant_seed}"
stop_out="$test_dir/stop.out"
"$tenantctl" stop "${stop_words[@]}" >"$stop_out" 2>&1 || { cat "$stop_out" >&2; fail "the advised stop failed"; }
grep -q "cancelled before it started" "$stop_out" || { cat "$stop_out" >&2; fail "the stop did not cancel lease $lease"; }
log "3. the advised stop cancelled lease $lease"

# --- 5. the accounts balance exactly ----------------------------------------------------------------
free_after_stop="$(free_of)"
reserved_after_stop="$(reserved_of)"
provider_after="$("$tenantctl" account balance --account "$provider_on_lease" --chain "$chain_rpc" | sed -n 's/^free: //p')"
check_out="$(refund_accounts_balance "$deposit" "$escrow_held" "$reserved_before_stop" "$reserved_after_stop" "$reserved_before" \
  "$free_before_stop" "$free_after_stop" "$FEE_BUDGET_UNITS")" || fail "the accounts do not balance: $check_out"
# The provider pays fees for its own calls meanwhile, so its balance may fall; it must not rise.
(( provider_after <= provider_before )) \
  || fail "the provider's free balance rose on the stop: $provider_before -> $provider_after"
escrow_state="$("$tenantctl" escrow status --chain "$chain_rpc" --lease "$lease")"
printf '%s\n' "$escrow_state" | grep -q 'escrow Refunded' \
  || { printf '%s\n' "$escrow_state" >&2; fail "the escrow of lease $lease is not Refunded"; }
log "4. the stop released the deposit $deposit and the escrow $escrow_held exactly; the reserved balance is back to $reserved_before; the provider's balance did not rise; the escrow is Refunded"
log "suite 114 passed"
