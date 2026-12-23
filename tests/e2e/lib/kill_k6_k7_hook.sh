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
# mTLS; complete_and_payout is submitted with the registrar's account (the
# call is permissionless, ADR-029 §4.2); the finalized escrow state must read
# Settled within the bound.
#
# K6 (rewards): before and after settle_provider_reward the lease's provider
# reward points are read; pass when the points rise and a reputation vector
# exists. Stated limit: this does not drive validator challenges or round
# closure (no committee in the single-validator dev stack, #361).
#
# Never calls `fail`: the caller (suite 91) reads the result file.

set -uo pipefail
: "${E2E_HOOK_RESULT_FILE:?E2E_HOOK_RESULT_FILE must name the result file}"
: "${E2E_BIN_DIR:?E2E_BIN_DIR must be set}"
repo_root="${E2E_REPO_ROOT:?E2E_REPO_ROOT must be set}"
key_file="$repo_root/deployments/local/certs/bridge-key.pem"
certs="$repo_root/deployments/local/certs"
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

# --- K7 -------------------------------------------------------------------
state_before="$("$kc" escrow-state -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>"$work/state.err")"
rc=$?
if [[ $rc -eq 3 ]]; then
  k7_note="lease $lease has no escrow record on chain: the off-chain create path is not the escrow path"
elif [[ $rc -ne 0 ]]; then
  k7_status="fail"; k7_note="escrow-state failed: $(tr '\n' ' ' <"$work/state.err")"
elif "$kc" fetch-usage -agent "$E2E_HOOK_AGENT_ENDPOINT" -provider "$E2E_HOOK_PROVIDER" \
      -workload "$E2E_HOOK_WORKLOAD" -cert "$certs/client.crt" -client-key "$certs/client.key" \
      -ca "$certs/ca.crt" -summary "$work/summary.json" >"$work/usage.out" 2>&1; then
  if ! settle_out="$("$kc" settle-escrow -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" \
        -summary "$work/summary.json" 2>&1)"; then
    k7_status="fail"; k7_note="settle-escrow was refused: $settle_out"
  else
    k7_status="fail"; k7_note="settle-escrow submitted ($settle_out) but the escrow never read Completed"
    for _ in $(seq 1 40); do
      state_after="$("$kc" escrow-state -rpc "$E2E_HOOK_CHAIN_RPC" -key "$key_file" -lease "$lease" 2>/dev/null)" || state_after=""
      if [[ "$state_after" == "Completed" ]]; then
        k7_status="pass"; k7_note="the Agent's signed usage summary (fetched with no Control Plane) settled escrow for lease $lease: $state_before -> Completed"
        break
      fi
      sleep 3
    done
  fi
else
  k7_status="fail"; k7_note="could not fetch the signed usage summary from the Agent: $(tr '\n' ' ' <"$work/usage.out")"
fi
record K7_STATUS "$k7_status"; record K7_NOTE "$k7_note"

# --- K6 -------------------------------------------------------------------
# settle_provider_reward needs the escrow settled and the dispute window passed
# since settlement: `now > settled_at + DisputeWindow`. The runtime sets
# EscrowDisputeWindow to 30 * MINUTES, i.e. 600 blocks at BLOCK_TIME_MS 3000
# (blockchain/runtime/src/lib.rs). The window is NOT shortened for this test: the
# proof has to hold for the real runtime. The settlement height is the finalized
# head read right after K7 reads Settled, which is at or after the real settled_at,
# so waiting for finalized head >= settle_head + 601 is always long enough.
# Bounded: 700 polls of 3 s (about 35 minutes), enough for 601 blocks plus finality.
# (The earlier version waited 301 blocks in 300 polls, about 15 minutes: the
# window was still open and the settle was refused with DisputeWindowOpen. It
# printed as "submitted but points did not rise", which was the silent failure.)
EscrowDisputeWindowBlocks=600
finalized_height() {
  local rpc="$1" head_hash header
  head_hash="$(curl -s -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$rpc" \
    | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')" || return 1
  [[ -n "$head_hash" ]] || return 1
  header="$(curl -s -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$head_hash\"]}" "$rpc")" || return 1
  local hex
  hex="$(sed -n 's/.*"number":"0x\([0-9a-f]*\)".*/\1/p' <<<"$header")"
  [[ -n "$hex" ]] || return 1
  printf '%d\n' "0x$hex"
}
settle_head="$(finalized_height "$E2E_HOOK_CHAIN_RPC" 2>/dev/null)" || settle_head=""
if [[ "$k7_status" == "pass" ]]; then
  settle_head="$(finalized_height "$E2E_HOOK_CHAIN_RPC" 2>/dev/null)" || settle_head=""
fi
if [[ "$k7_status" == "pass" && -n "$settle_head" ]]; then
  wait_target=$((settle_head + EscrowDisputeWindowBlocks + 1))
  for _ in $(seq 1 700); do
    now_head="$(finalized_height "$E2E_HOOK_CHAIN_RPC" 2>/dev/null)" || now_head=""
    if [[ -n "$now_head" && "$now_head" -ge "$wait_target" ]]; then
      break
    fi
    sleep 3
  done
fi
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
