#!/usr/bin/env bash
# Suite 90: issue #338 -- the "kill the Control Plane" test (ADR-043 §2 K1-K9),
# reported row by row, never as one global pass/fail.
#
# What this suite does today, honestly:
#
#   - It runs suite 70 (ADR-045 spec delivery, row 1) as a child process.
#     Suite 70's row 1 is the one existing E2E path where the tenant submits
#     a workload with the Control Plane STOPPED, the chain decides and
#     reserves, and the Agent deploys and confirms on chain. That run is the
#     evidence for K2 (tenant submission + escrow), K3 (scheduling by the
#     chain) and K4 (RUNNING only after finalized confirmation). The mapping
#     is coarse on purpose: suite 70 passing means these three rows pass;
#     suite 70 failing marks all three as failed, with its log path.
#
#   - Every row but a skipped K8 must read "pass": a row that was not exercised
#     fails the suite like a failed one. Rows:
#       K1  provider join without the Control Plane: suite 85, run as a child.
#       K5  stop by the tenant with the Control Plane down: suite 70's row 1
#           step after K4 (tenantctl stop, then the Agent removes the container).
#       K6  rewards: suite 91 (its hook). The validator half (challenges, proofs,
#           reputation) is suite 89's, which runs on its own.
#       K7  escrow settlement to the provider: suite 91 (its hook), from the Agent's
#           signed usage with no Control Plane: a charge above zero, then the same
#           amount on the provider's balance after the dispute window.
#       K8  private networking between workloads (ADR-065): suite 99 rows 1 to
#           3, run as a child after the others. Two workloads of one tenant
#           network on two providers reach each other with the Control Plane
#           stopped, never in clear; a workload outside the network does not.
#           Needs on-chain scheduling and the WireGuard kernel module, and,
#           outside GitHub Actions, E2E_MESH_PRIVILEGED=1 (suite 99 starts a very
#           privileged container). SKIPPED is accepted only with on-chain
#           scheduling off; with it on, a skipped K8 fails the suite.
#       K9  reconstruction of workload state by an authorized party: covered
#           by the "K9" block below (ADR-043 §2, issue #339). One workload
#           reaches RUNNING with the CP up; its signed WORKLOAD_LIFECYCLE log
#           is exported from event_log; the CP is STOPPED; cmd/observe
#           rebuilds the state from that file alone, trusting only the CP's
#           signer key, which the CP logs at startup. Limits, stated: the log
#           is signed by the CP's key, not by Agents and tenants (ADR-043 §3,
#           still #339), and no empty-database Portal rebuild is exercised.
#
# Report: one markdown file per run under tests/e2e/reports/ (override with
# E2E_REPORT_DIR), with a line per row. Nightly CI uploads that directory.
#
# On-chain scheduling (issue #50): when the Control Plane runs with
# OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true, the chain places the
# K9 workload too. It can only choose a provider with an offer on chain, and the
# Compose Agent publishes one only in pull (or verify) mode, so this suite then
# requires pull, waits for that offer, and requires the workload on that Agent
# with its deployment confirmed on chain. With the flag off, the K9 workload is
# placed by the Control Plane, as before.
#
# Precondition: the full Compose stack is up (`make dev-up`). Suite 70 stops
# the Control Plane for its own body and restores it in its cleanup trap, so
# this suite does not leave it stopped.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

report_dir="${E2E_REPORT_DIR:-$repo_root/tests/e2e/reports${OPENINFRA_PORT_OFFSET:+-$OPENINFRA_PORT_OFFSET}}"
mkdir -p "$report_dir"
report_file="$report_dir/kill-control-plane-$E2E_RUN_ID.md"
# Logs live in E2E_LOG_DIR and are never deleted: they are the only record of
# a failure, so nothing in this suite's cleanup removes them.
log_dir="${E2E_LOG_DIR:-${TMPDIR:-/tmp}/openinfra-e2e-logs/$E2E_RUN_ID}"
mkdir -p "$log_dir"
export E2E_LOG_DIR="$log_dir"
sub_log_dir="$log_dir/suite-90-files"
mkdir -p "$sub_log_dir"

# --- the Compose Agent runs in the mode asked for -----------------------------
# AGENT_CHAIN_MODE is make dev-up's own variable, with its default. A stack asked
# for pull whose Agent runs in off would prove nothing about pull.
asked_mode="${AGENT_CHAIN_MODE:-pull}"
wait_until 60 2 "the Compose Agent's log to name its chain mode" compose_agent_mode \
  || fail "the Compose Agent's log does not say which chain mode it runs in (docker compose logs provider-agent)"
agent_mode="$(compose_agent_mode)"
[[ "$agent_mode" == "$asked_mode" ]] \
  || fail "the Compose Agent runs in chain_mode $agent_mode, and $asked_mode was asked for (AGENT_CHAIN_MODE, default pull)"
log "the Compose Agent runs in chain_mode $agent_mode, as asked"

# --- on-chain scheduling: the Compose Agent must be a candidate --------------
onchain_scheduling="$(control_plane_env OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED)"
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
compose_agent_account=""
if [[ "$onchain_scheduling" == "true" ]]; then
  [[ "$agent_mode" == "pull" ]] \
    || fail "the Control Plane schedules on chain and the Compose Agent runs in $agent_mode: suite 90 needs it in pull. Start the stack with: make dev-up AGENT_CHAIN_MODE=pull"
  ensure_shared_binaries
  ensure_chainverify_tool
  compose_agent_account="$("${compose[@]}" exec -T provider-agent /usr/local/bin/openinfra-agent account | tr -d '[:space:]')"
  [[ "$compose_agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the Compose Agent's chain account: '$compose_agent_account'"
  wait_until 180 5 "the Compose Agent's offer on chain" \
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$compose_agent_account" \
    || fail "the Compose Agent ($compose_agent_account) has no offer on chain after 180 s: the chain cannot schedule on it (docker compose logs provider-agent)"
  log "on-chain scheduling is on; the Compose Agent's offer is on chain (account $compose_agent_account)"
fi

rows=(K1 K2 K3 K4 K5 K6 K7 K8 K9)
declare -A row_status=()
declare -A row_note=()
for r in "${rows[@]}"; do
  row_status[$r]="non disponible"
  row_note[$r]="pas encore couvert par une suite E2E (voir l'en-tête de cette suite)"
done
row_note[K6]="la suite 91 n'a pas tourné"
row_note[K7]="la suite 91 n'a pas tourné"
row_note[K8]="la suite 99 n'a pas tourné"
row_note[K9]="pas de suite qui reconstruit l'état depuis la chaîne et le journal signé"

# --- K9 (ADR-043 §2, issue #339): observe one workload with the CP stopped ---
# Runs before suite 70, which stops the CP in its own body. Every step that
# can fail sets k9_note and returns 1; nothing here calls `fail`, so the
# report below is always written and the failure lands in row K9 only.
k9_note=""
# --- K9 diagnostics -----------------------------------------------------------
# A failed K9 command keeps its own stdout and stderr in the report folder, and
# its note carries the last stderr line. The Control Plane's last log lines go
# to the suite log too. Secrets are removed: API keys, and any line that names a
# password, token, key or DATABASE_URL.
k9_diag_dir="${E2E_REPORT_DIR:-$repo_root/tests/e2e/reports}/k9-diagnostics-$E2E_RUN_ID"
k9_cp_tail() {
  "${compose[@]}" logs --no-color --tail=100 control-plane 2>/dev/null \
    | sed -E 's/oiu_[0-9a-f]{64}/oiu_<redacted>/g' \
    | grep -viE 'secret|password|token|api_key|private|DATABASE_URL' || true
}
# k9_cmd_failed <label> <stdout file> <stderr file>: copy both into the report
# folder, set k9_note to the label and the stderr's last line, print the CP tail.
k9_cmd_failed() {
  local label="$1" out="$2" err="$3" last
  mkdir -p "$k9_diag_dir"
  cp -f "$out" "$k9_diag_dir/$label.out" 2>/dev/null || true
  cp -f "$err" "$k9_diag_dir/$label.err" 2>/dev/null || true
  last="$(grep -v '^[[:space:]]*$' "$err" 2>/dev/null | tail -n 1 | sed -E 's/oiu_[0-9a-f]{64}/oiu_<redacted>/g')"
  k9_note="$label failed: ${last:-no stderr} (stdout and stderr in $k9_diag_dir/$label.out and .err)"
  {
    echo "----- $label stderr (last 40 lines) -----"
    tail -n 40 "$err" 2>/dev/null | sed -E 's/oiu_[0-9a-f]{64}/oiu_<redacted>/g' || true
    echo "----- Control Plane log, last 100 lines (redacted) -----"
    k9_cp_tail
    echo "----- end -----"
  } | tee "$k9_diag_dir/$label.cp-tail.log" >&2
}

k9_observe_without_cp() {
  local user_out user_id api_key image_ref submit_out workload_id
  local get_out state provider_id container_id trust_key log_file view_file
  local lease_id confirm_block compose_provider_id
  local state_in_view provider_in_view container_in_view workload_in_view

  ensure_shared_binaries
  if ! (cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/observe" ./cmd/observe) >"$sub_log_dir/k9-build.log" 2>&1; then
    k9_note="could not build cmd/observe (see $sub_log_dir/k9-build.log)"; return 1
  fi

  mkdir -p "$sub_log_dir"
  if ! user_out="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-kill-cp-k9" 2>"$sub_log_dir/k9-create-user.err")"; then
    printf '%s\n' "$user_out" >"$sub_log_dir/k9-create-user.out"
    k9_cmd_failed k9-create-user "$sub_log_dir/k9-create-user.out" "$sub_log_dir/k9-create-user.err"
    return 1
  fi
  user_id="$(sed -n 's/^user_id: //p' <<<"$user_out")"
  api_key="$(sed -n 's/^api_key: //p' <<<"$user_out" | awk '{print $1}')"
  [[ "$user_id" =~ ^[0-9a-f-]{36}$ && "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] \
    || { k9_note="create-user did not return a user_id and api_key"; return 1; }
  register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';\" >/dev/null 2>&1 || true"

  # The same disposable image pin suite 00 uses (pause sits idle, no privileges).
  docker pull -q registry.k8s.io/pause:3.9 >/dev/null \
    || { k9_note="could not pull the pinned pause image"; return 1; }
  image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"

  # Submit through the CP (it is up here) and wait for RUNNING, as suite 00 does.
  submit_out="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$image_ref" 0.1 64 0 300)" \
    || { k9_note="workloadctl submit failed: $submit_out"; return 1; }
  workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_out")"
  [[ "$workload_id" =~ ^[0-9a-f-]{36}$ ]] || { k9_note="submit did not return a workload_id"; return 1; }
  register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$workload_id';\" >/dev/null 2>&1 || true"

  state="" get_out="" container_id="" provider_id=""
  for _ in $(seq 1 90); do
    get_out="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" get "$workload_id" 2>/dev/null)" || get_out=""
    state="$(sed -n 's/^state: //p' <<<"$get_out")"
    container_id="$(sed -n 's/^container_id: //p' <<<"$get_out")"
    provider_id="$(sed -n 's/^provider_id: //p' <<<"$get_out")"
    [[ "$state" == "WORKLOAD_STATE_RUNNING" || "$state" == "WORKLOAD_STATE_FAILED" ]] && break
    sleep 3
  done
  [[ -n "$container_id" ]] && register_cleanup "docker rm -f \"$container_id\" >/dev/null 2>&1 || true"
  if [[ "$state" != "WORKLOAD_STATE_RUNNING" ]]; then
    k9_note="workload $workload_id never reached RUNNING (last state: ${state:-none})"
    if [[ "$onchain_scheduling" == "true" ]]; then
      local chosen
      chosen="$("${compose[@]}" logs --no-color control-plane 2>/dev/null \
        | grep "on-chain scheduling decision workload_id=$workload_id " | grep -oE 'provider_id=[0-9a-f]{64}' | tail -1 | cut -d= -f2)" || chosen=""
      k9_note+="; provider chosen by the chain: ${chosen:-none}. If it is not the Compose Agent, a stopped provider still has its offer on chain (an earlier suite's cleanup did not run or said WARNING): start from a fresh stack (make dev-clean)"
    fi
    return 1
  fi
  [[ -n "$provider_id" && -n "$container_id" ]] || { k9_note="RUNNING workload lacks provider_id or container_id"; return 1; }

  # On-chain scheduling: only a lease the chain scheduled can carry a deployment
  # confirmation, and only its provider can sign it.
  if [[ "$onchain_scheduling" == "true" ]]; then
    lease_id="$(psql_exec "SELECT lease_id FROM workloads WHERE workload_id='$workload_id';" | tr -d '[:space:]')"
    [[ "$lease_id" =~ ^[0-9]+$ ]] || { k9_note="workload $workload_id is RUNNING with no on-chain lease (lease_id '$lease_id')"; return 1; }
    compose_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://provider-agent:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]')"
    [[ "$provider_id" == "$compose_provider_id" ]] \
      || { k9_note="the chain placed workload $workload_id on provider $provider_id, not on the Compose Agent ($compose_provider_id)"; return 1; }
    confirm_block=0
    for _ in $(seq 1 24); do
      confirm_block="$(deploy_confirmation_block "$lease_id")" || confirm_block=0
      [[ "$confirm_block" != "0" ]] && break
      sleep 5
    done
    [[ "$confirm_block" != "0" ]] || { k9_note="lease $lease_id was not confirmed on chain within 120 s: the chain did not schedule it, or the Agent's confirmation did not land"; return 1; }
    log "K9: the chain scheduled lease $lease_id on the Compose Agent, which confirmed its deployment at block $confirm_block"
  fi

  # Export the signed lifecycle log while the CP is up (it only reads Postgres),
  # and take the CP's signer key from its startup log: the trust anchor.
  log_file="$sub_log_dir/k9-workload-log.json"
  view_file="$sub_log_dir/k9-view.json"
  # Keep the command's own error: the report must say why the export failed,
  # not just that it did. The full stderr stays in the suite's log directory.
  if ! "$E2E_BIN_DIR/controlplane-admin" export-workload-log "$workload_id" "$log_file" >"$sub_log_dir/k9-export.out" 2>"$sub_log_dir/k9-export.err"; then
    k9_cmd_failed k9-export-workload-log "$sub_log_dir/k9-export.out" "$sub_log_dir/k9-export.err"
    return 1
  fi
  trust_key="$("${compose[@]}" logs --no-color control-plane 2>/dev/null \
    | grep -oE 'ed25519_public_key=[0-9a-f]{64}' | tail -1 | cut -d= -f2)"
  [[ "$trust_key" =~ ^[0-9a-f]{64}$ ]] || { k9_note="the Control Plane did not log its event-signer key at startup"; return 1; }

  # The observation itself happens with the CP STOPPED.
  "${compose[@]}" stop control-plane >/dev/null \
    || { k9_note="could not stop the control-plane for the observation"; return 1; }
  register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"

  if ! "$E2E_BIN_DIR/observe" -log "$log_file" -trust "$trust_key" >"$view_file" 2>"$sub_log_dir/k9-observe.err"; then
    k9_cmd_failed k9-observe "$view_file" "$sub_log_dir/k9-observe.err"
    k9_note="observe rejected the exported log under the CP's key: ${k9_note}"; return 1
  fi
  state_in_view="$(sed -n 's/^  "state": "\(.*\)",\{0,1\}$/\1/p' "$view_file")"
  workload_in_view="$(sed -n 's/^  "workload_id": "\(.*\)",\{0,1\}$/\1/p' "$view_file")"
  provider_in_view="$(sed -n 's/^  "provider_id": "\(.*\)",\{0,1\}$/\1/p' "$view_file")"
  container_in_view="$(sed -n 's/^  "container_id": "\(.*\)",\{0,1\}$/\1/p' "$view_file")"
  [[ "$state_in_view" == "RUNNING" ]] || { k9_note="observe reports state '$state_in_view', expected RUNNING"; return 1; }
  [[ "$workload_in_view" == "$workload_id" ]] || { k9_note="observe reports workload '$workload_in_view', expected $workload_id"; return 1; }
  [[ "$provider_in_view" == "$provider_id" ]] || { k9_note="observe reports provider '$provider_in_view', workloadctl reports '$provider_id'"; return 1; }
  [[ "$container_in_view" == "$container_id" ]] || { k9_note="observe reports container '$container_in_view', workloadctl reports '$container_id'"; return 1; }

  # Negative: the same log must be refused under a key that is not the signer's.
  local other_key="0000000000000000000000000000000000000000000000000000000000000000"
  [[ "$other_key" != "$trust_key" ]] || other_key="0000000000000000000000000000000000000000000000000000000000000001"
  if "$E2E_BIN_DIR/observe" -log "$log_file" -trust "$other_key" >"$sub_log_dir/k9-untrusted.out" 2>/dev/null; then
    k9_note="observe accepted the log under a key that did not sign it"; return 1
  fi
  [[ ! -s "$sub_log_dir/k9-untrusted.out" ]] || { k9_note="observe printed a view for a rejected log"; return 1; }

  # Restart the CP and stop the workload through it, releasing its capacity.
  "${compose[@]}" start control-plane >/dev/null || { k9_note="could not restart the control-plane after the observation"; return 1; }
  wait_service_healthy control-plane 120 || { k9_note="control-plane did not become healthy after restart"; return 1; }
  OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload_id" >/dev/null 2>&1 \
    || log "warning: workloadctl stop $workload_id failed during K9 cleanup; the cleanup trap removes the container"

  k9_note="observe rebuilt RUNNING (provider, container, workload id) from the exported signed log with the CP stopped; an untrusted key is refused. Signer: the CP key only (Agents and tenants do not sign yet, #339)."
  return 0
}

if k9_observe_without_cp; then
  row_k9="pass"
else
  row_k9="fail"
  [[ -n "$k9_note" ]] || k9_note="K9 failed without a note"
fi


# Suite 85 is the evidence for K1. Run it as a child process: it owns its own
# fixtures and cleanup trap, and run.sh's contract is one suite per process.
sub85_log="$sub_log_dir/suite-85.log"
log "running suite 85 (evidence for K1) with the Control Plane stopped; log: $sub85_log"
if bash "$repo_root/tests/e2e/suites/85-provider-join-no-cp.sh" >"$sub85_log" 2>&1; then
  sub85_status="pass"
  row_status[K1]="pass"; row_note[K1]="suite 85 : register, bond, vérification par gouvernance et activate par l'Agent ; Control Plane arrêté"
else
  sub85_status="fail"
  row_status[K1]="fail"; row_note[K1]="suite 85 a échoué ; journal : $sub85_log"
fi


# ORDER (review, 23 Dec): suite 85 (K1) runs before suites 70 and 91 (K2-K7), so K6 is the
# last reward step, after K7 and K9. The K9 row is computed above; its status is set here.
# Suite 70 is the evidence for K2-K4. Run it as a child process: it owns its
# own fixtures and cleanup trap, and run.sh's contract is one suite per process.
# Suite 91 runs suite 70 with a hook (issue #338, ADR-047 slice 5): suite 70
# is still the evidence for K2-K4, and the hook drives K6 and K7 while the
# lease and Agent are alive. Suite 91 reports its own rows through a result file.
sub_log="$log_dir/suite-91.log"
k67_results="$log_dir/k6-k7-results.log"
: >"$k67_results"
log "running suite 91 (suite 70 for K2-K4, the K6/K7 hook) with the Control Plane stopped in its body; log: $sub_log"
set +e
E2E_KILL_RESULT_FILE="$k67_results" bash "$repo_root/tests/e2e/suites/91-kill-k6-k7.sh" >"$sub_log" 2>&1
sub91_rc=$?
set -e
if [[ $sub91_rc -eq 0 ]]; then
  sub91_status="pass"
else
  sub91_status="fail"
  echo "[suite 90] FAIL: sub-suite 91 (K6/K7, which runs suite 70) exited $sub91_rc" >&2
  echo "----- last 100 lines of suite 91 ($sub_log) -----" >&2
  tail -n 100 "$sub_log" >&2 || true
  echo "----- end of suite 91 output; full log: $sub_log -----" >&2
fi
# Tolerant reads: a missing or short result file must never abort this suite
# with set -e (that is how an earlier run exited 2 with no message).
# shellcheck source=tests/e2e/lib/k67_results.sh
. "$repo_root/tests/e2e/lib/k67_results.sh"
sub70_status="$(k67_fact "$k67_results" SUITE70_STATUS)"
[[ -n "$sub70_status" ]] || sub70_status="fail"
row_status[K6]="$(k67_fact "$k67_results" K6_STATUS)"; row_note[K6]="$(k67_fact "$k67_results" K6_NOTE)"
row_status[K7]="$(k67_fact "$k67_results" K7_STATUS)"; row_note[K7]="$(k67_fact "$k67_results" K7_NOTE)"
# A missing or incomplete result from suite 91 is a failure of K6 and K7, never a
# success and never silently "non disponible": suite 90 then exits non-zero.
if ! k67_complete "$k67_results"; then
  if [[ -f "$k67_results" ]]; then reason="le fichier existe mais il est incomplet"; else reason="le fichier n'existe pas"; fi
  if [[ "$sub70_status" == "fail" || -z "$(k67_fact "$k67_results" SUITE70_STATUS)" ]]; then
    cause="probablement une conséquence de l'échec de la suite 70 (K2 à K4), qui arrête la suite 91 avant d'écrire son fichier"
  else
    cause="la suite 91 a tourné (statut $sub91_status, code $sub91_rc) sans écrire de résultat complet"
  fi
  echo "[suite 90] FAIL: résultat de la suite 91 absent ou incomplet : $reason ($k67_results) ; $cause" >&2
  for r in K6 K7; do
    if [[ -z "${row_status[$r]}" ]]; then
      row_status[$r]="fail"
      row_note[$r]="résultat de la suite 91 absent ou incomplet ($reason) ; $cause ; journal : $sub_log"
    fi
  done
fi

if [[ "$sub70_status" == "pass" ]]; then
  row_status[K2]="pass"; row_note[K2]="suite 70 ligne 1 : soumission tenant sans Control Plane (tenantctl, escrow)"
  row_status[K3]="pass"; row_note[K3]="suite 70 ligne 1 : la chaîne décide et réserve (schedule_workload)"
  row_status[K4]="pass"; row_note[K4]="suite 70 ligne 1 : l'Agent déploie ; RUNNING confirmé on-chain (marqueur de confirmation finalisée)"
else
  for r in K2 K3 K4; do
    row_status[$r]="fail"
    row_note[$r]="suite 70 a échoué ; journal : $sub_log"
  done
fi

# K5 is suite 70's row 1 step after K4 (the tenant's own signed stop, then the
# Agent removing the container), so it rides on the same run. It never reads as
# "non disponible" when that step did not run: a missing step is a failure.
if [[ "$sub70_status" == "pass" ]]; then
  row_status[K5]="pass"; row_note[K5]="suite 70 ligne 1, K5 : arrêt signé par le tenant (tenantctl stop, lease Completed finalisé) puis le conteneur retiré par l'Agent, Control Plane arrêté"
else
  row_status[K5]="fail"; row_note[K5]="suite 70 a échoué avant ou pendant l'étape K5 (arrêt signé par le tenant) ; journal : $sub_log"
fi

row_status[K9]="$row_k9"
row_note[K9]="$k9_note"

# Last: if its two Agents' offers are not withdrawn at its end, no later row meets them.
sub99_log="$sub_log_dir/suite-99.log"
if [[ "$onchain_scheduling" != "true" ]]; then
  sub99_status="SKIPPED"
  row_status[K8]="SKIPPED"; row_note[K8]="planification on-chain désactivée pour ce run : voir la suite 99"
elif [[ "${GITHUB_ACTIONS:-}" != "true" && "${E2E_MESH_PRIVILEGED:-}" != "1" ]]; then
  sub99_status="SKIPPED"
  row_status[K8]="SKIPPED"; row_note[K8]="conteneur privilégié non autorisé hors CI (E2E_MESH_PRIVILEGED=1) : voir la suite 99"
elif log "running suite 99 rows 1 to 3 (evidence for K8); log: $sub99_log" &&
  E2E_MESH_ROWS=k8 timeout 1500 bash "$repo_root/tests/e2e/suites/99-mesh.sh" >"$sub99_log" 2>&1; then
  sub99_status="pass"
  row_status[K8]="pass"; row_note[K8]="suite 99 lignes 1 à 3 : deux workloads d'un réseau, deux fournisseurs, Control Plane arrêté, rien en clair ; hors réseau, rien ne passe"
else
  sub99_status="fail"
  row_status[K8]="fail"; row_note[K8]="suite 99 a échoué ; journal : $sub99_log"
  tail -n 60 "$sub99_log" >&2 || true
fi


{
  echo "# Kill-Control-Plane report (issue #338, ADR-043 §2)"
  echo
  echo "- Run: \`$E2E_RUN_ID\`"
  echo "- Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "- Mode de l'Agent du banc, lu dans son journal : $agent_mode"
  echo "- Ordonnancement sur la chaîne : ${onchain_scheduling:-false}"
  echo "- Suite 85 (evidence K1): ${sub85_status:-not run}"
  echo "- Suite 70 (evidence K2-K4): $sub70_status"
  echo "- Suite 91 (K6, K7 via the suite 70 hook): $sub91_status"
  echo "- Suite 99 rows 1-3 (evidence K8): $sub99_status"
  echo
  echo "| Row | Statut | Détail |"
  echo "|---|---|---|"
  for r in "${rows[@]}"; do
    echo "| $r | ${row_status[$r]} | ${row_note[$r]} |"
  done
} >"$report_file"

cat "$report_file"
log "report written to $report_file"

# Every row must read "pass": one that was not exercised is not a success. A
# skipped K8 is the one exception, and only when on-chain scheduling is off: it is
# then proven, or not, by suite 99 itself.
statuses=()
for r in "${rows[@]}"; do
  [[ "$r" == "K8" && "${row_status[$r]}" == "SKIPPED" && "$onchain_scheduling" != "true" ]] || statuses+=("$r=${row_status[$r]}")
done
not_passed="$(k67_not_passed "${statuses[@]}" | tr '\n' ' ')"
if [[ -n "$not_passed" ]]; then
  fail "row(s) not passed: $not_passed-- see $report_file and $sub_log"
fi
log "K1 to K7 and K9 passed; K8: ${row_status[K8]} (see report)"
