#!/usr/bin/env bash
# Hook for suite 70 (run by suite 91): ADR-043 §2 K6 and K7, issue #338.
#
# Runs while the lease is still on chain and the Agent is still up. Suite 70
# passes the lease, provider, workload, Agent endpoint and chain RPC in
# E2E_HOOK_* (see suite 70's hook block). It drives the chain with no Control
# Plane in the path, through cmd/killchain, and writes one KEY=VALUE line per
# fact to $E2E_HOOK_RESULT_FILE:
#
#   K7_STATUS / K7_NOTE   pass | fail | non disponible
#   K6_STATUS / K6_NOTE   pass | fail | non disponible
#
# K7 (settlement): the Agent's signed usage summary is fetched directly over
# mTLS and submitted in complete_and_payout with the registrar's account (the
# call is permissionless, ADR-029 §4.2). A statement with no usage closes the
# escrow too, so a closed escrow proves no payment. K7 passes only when, on the
# finalized chain:
#   - the escrow reads Completed with a charge above zero, equal to the usage
#     times the prices suite 70 funded it with;
#   - after the dispute window, PayoutReleased names that lease, provider and
#     amount, and the provider's free balance gained exactly that amount, less the
#     protocol fee computed as the pallet does, in that block.
#
# K6 (rewards): needs K7. The provider's reward points are read before and after
# settle_provider_reward; pass when they rise by the non-zero amount the pallet
# recorded for the lease. Stated limit: validator challenges and round closure
# are suite 89's.
#
# Never calls `fail`: the caller (suite 91) reads the result file.

set -uo pipefail
: "${E2E_HOOK_RESULT_FILE:?E2E_HOOK_RESULT_FILE must name the result file}"
: "${E2E_BIN_DIR:?E2E_BIN_DIR must be set}"
repo_root="${E2E_REPO_ROOT:?E2E_REPO_ROOT must be set}"
key_file="$repo_root/deployments/local/certs/bridge-key.pem"
certs="$repo_root/deployments/local/certs"
# shellcheck source=tests/e2e/lib/k67_results.sh
. "$repo_root/tests/e2e/lib/k67_results.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

k7_status="non disponible"; k7_note=""
k6_status="non disponible"; k6_note=""
record() { printf '%s=%s\n' "$1" "$2" >>"$E2E_HOOK_RESULT_FILE"; }

if ! (cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/killchain" ./cmd/killchain) >"$work/build.log" 2>&1; then
  k7_note="could not build cmd/killchain (see $work/build.log)"; k6_note="$k7_note"
  record K7_STATUS "$k7_status"; record K7_NOTE "$k7_note"
  record K6_STATUS "$k6_status"; record K6_NOTE "$k6_note"
  exit 0
fi
kc="$E2E_BIN_DIR/killchain"
lease="$E2E_HOOK_LEASE"

finalized_height() {
  local rpc="$1" head_hash header hex
  head_hash="$(curl -s -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$rpc" \
    | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')" || return 1
  [[ -n "$head_hash" ]] || return 1
  header="$(curl -s -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$head_hash\"]}" "$rpc")" || return 1
  hex="$(sed -n 's/.*"number":"0x\([0-9a-f]*\)".*/\1/p' <<<"$header")"
  [[ -n "$hex" ]] || return 1
  printf '%d\n' "0x$hex"
}

# wait_for_height <block>: bounded at 700 polls of 3 s (about 35 minutes), enough
# for the 601 blocks of the dispute window plus finality.
wait_for_height() {
  local target="$1" now_head
  for _ in $(seq 1 700); do
    now_head="$(finalized_height "$E2E_HOOK_CHAIN_RPC" 2>/dev/null)" || now_head=""
    [[ -n "$now_head" && "$now_head" -ge "$target" ]] && return 0
    sleep 3
  done
  return 1
}

# The runtime sets EscrowDisputeWindow to 30 * MINUTES, i.e. 600 blocks at
# BLOCK_TIME_MS 3000 (blockchain/runtime/src/lib.rs). It is NOT shortened for this
# test: the proof has to hold for the real runtime. The charge is held until the
# window has passed, and settle_provider_reward needs `now > settled_at + window`.
EscrowDisputeWindowBlocks=600

# --- K7 -------------------------------------------------------------------
# Sets k7_status and k7_note.
prove_payment() {
  local state_before rc settle_out settle_block expected charged="" payout="" release_out="" paid_block paid fee credited
  k7_status="fail"
  state_before="$("$kc" escrow-state -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>"$work/state.err")"
  rc=$?
  if [[ $rc -eq 3 ]]; then
    k7_status="non disponible"; k7_note="lease $lease has no escrow record on chain"
    return
  elif [[ $rc -ne 0 ]]; then
    k7_note="escrow-state failed: $(tr '\n' ' ' <"$work/state.err")"
    return
  fi
  if ! "$kc" fetch-usage -rpc "$E2E_HOOK_CHAIN_RPC" -agent "$E2E_HOOK_AGENT_ENDPOINT" -provider "$E2E_HOOK_PROVIDER" \
      -workload "$E2E_HOOK_WORKLOAD" -cert "$certs/client.crt" -client-key "$certs/client.key" \
      -ca "$certs/ca.crt" -summary "$work/summary.json" >"$work/usage.out" 2>&1; then
    k7_note="could not fetch the signed usage summary from the Agent: $(tr '\n' ' ' <"$work/usage.out")"
    return
  fi
  expected="$(summary_charge "$work/summary.json")"
  if [[ -z "$expected" || "$expected" -eq 0 ]]; then
    k7_note="the Agent's signed usage is worth '${expected:-unreadable}': closing the escrow with it would pay nothing"
    return
  fi
  if ! settle_out="$("$kc" settle-escrow -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" \
      -summary "$work/summary.json" 2>&1)"; then
    k7_note="settle-escrow was refused: $settle_out"
    return
  fi
  settle_block="$(sed -n 's/.*included in block \([0-9]*\) and succeeded.*/\1/p' <<<"$settle_out")"
  if [[ -z "$settle_block" ]]; then
    k7_note="settle-escrow did not succeed on chain: $settle_out"
    return
  fi
  for _ in $(seq 1 40); do
    charged="$("$kc" escrow-charged -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>/dev/null)" || charged=""
    [[ "$charged" == "Completed "* ]] && break
    sleep 3
  done
  if [[ "$charged" != "Completed $expected" ]]; then
    k7_note="the signed usage is worth $expected, but the finalized escrow reads '${charged:-unreadable}' (want 'Completed $expected')"
    return
  fi

  # The Agent releases its own payouts once they are due, so it may be first: the
  # call's refusal only matters when no payout is found.
  if ! wait_for_height "$((settle_block + EscrowDisputeWindowBlocks + 1))"; then
    k7_note="the dispute window of block $settle_block did not end within the bound"
    return
  fi
  for _ in $(seq 1 20); do
    payout="$("$kc" payout -rpc "$E2E_HOOK_CHAIN_RPC" -lease "$lease" -provider "$E2E_HOOK_PROVIDER" \
      -from-block "$((settle_block + EscrowDisputeWindowBlocks))" 2>"$work/payout.err")" && break
    payout=""
    release_out="$("$kc" release-payout -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>&1)"
    sleep 6
  done
  if [[ -z "$payout" ]]; then
    k7_note="the charge of $expected was never paid out: no PayoutReleased for lease $lease after block $((settle_block + EscrowDisputeWindowBlocks)) (release-payout: $(tr '\n' ' ' <<<"$release_out"); payout: $(tr '\n' ' ' <"$work/payout.err"))"
    return
  fi
  read -r paid_block paid fee credited <<<"$payout"
  if [[ "$paid" != "$expected" || "$credited" != "$((paid - fee))" ]]; then
    k7_note="lease $lease was charged $expected, but block $paid_block released $paid with a protocol fee of $fee and the provider's balance gained $credited"
    return
  fi
  k7_status="pass"
  k7_note="the Agent's signed usage (fetched with no Control Plane) charged $expected on lease $lease ($state_before -> Completed, block $settle_block); block $paid_block released $paid, protocol fee $fee, and the provider's free balance gained $credited"
}
prove_payment
record K7_STATUS "$k7_status"; record K7_NOTE "$k7_note"

# --- K6 -------------------------------------------------------------------
# The dispute window is already over here: K7 passes only after it.
points_before="$("$kc" reward -rpc "$E2E_HOOK_CHAIN_RPC" -provider "$E2E_HOOK_PROVIDER" 2>/dev/null)" || points_before=""
if [[ "$k7_status" != "pass" ]]; then
  k6_status="fail"; k6_note="settle_provider_reward needs the escrow settled (K7), which did not pass: $k7_note"
elif settle_reward_out="$("$kc" settle-reward -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>&1)"; then
  # settle-reward waits for inclusion and fails by name on a dispatch error. Here, the
  # pallet's own record of what it credited is the reference: ProcessedLeases[lease]
  # is written once, with the points, when the settle succeeds. The check proves the
  # lease was credited exactly once and that the provider's balance moved by that
  # amount. It does NOT prove the formula is right; the formula's unit tests in
  # blockchain/pallets/rewards are the place for that.
  processed=""
  for _ in $(seq 1 40); do
    processed="$("$kc" processed-lease -rpc "$E2E_HOOK_CHAIN_RPC" -lease "$lease" 2>/dev/null)" || processed=""
    if [[ -n "$processed" && "$processed" != "missing" ]]; then
      break
    fi
    sleep 3
  done
  points_after="$("$kc" reward -rpc "$E2E_HOOK_CHAIN_RPC" -provider "$E2E_HOOK_PROVIDER" 2>/dev/null)" || points_after=""
  if [[ "$processed" == "missing" || -z "$processed" ]]; then
    k6_status="fail"; k6_note="settle_provider_reward was included, but the pallet holds no ProcessedLeases record for lease $lease, so the lease was not credited"
  elif [[ "$processed" -eq 0 ]]; then
    k6_status="fail"; k6_note="ProcessedLeases for lease $lease is 0: nothing was credited"
  elif [[ -z "$points_before" || -z "$points_after" ]]; then
    k6_status="fail"; k6_note="the provider's points could not be read before or after the settle (before=${points_before:-unreadable}, after=${points_after:-unreadable})"
  elif (( points_after - points_before != processed )); then
    k6_status="fail"; k6_note="the provider's points moved by $((points_after - points_before)) but the pallet credited $processed for lease $lease"
  else
    # No reputation-vector check here: a vector comes from validator rounds, which suite
    # 90 does not run (suite 94), and the pallet does not need one (it uses the neutral
    # default for an unscored provider). The early look (51240671081) showed the settle
    # itself worked (points 0 -> 943) and only that check failed.
    k6_status="pass"
    k6_note="lease $lease was credited exactly once: ProcessedLeases holds $processed and the provider's points moved $points_before -> $points_after by the same amount. This proves exactly-once crediting, not that the reward formula is right (the formula's own unit tests cover that). Not asserted: validator challenges, reputation vectors and round closure (suite 94, #361)."
  fi
else
  k6_status="fail"; k6_note="settle_provider_reward was refused: $settle_reward_out"
fi
record K6_STATUS "$k6_status"; record K6_NOTE "$k6_note"
exit 0
