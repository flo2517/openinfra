#!/usr/bin/env bash
# Suite 91: issue #338, ADR-043 §2 rows K6 (rewards) and K7 (settlement),
# driven with the Control Plane STOPPED.
#
# It runs suite 70 as a child, with E2E_SUITE70_HOOK pointing at
# lib/kill_k6_k7_hook.sh. Suite 70 creates the lease, delivers and confirms
# the workload, and has the tenant stop it, all with the Control Plane down.
# The hook runs before suite 70's cleanup, while the Agent is still up, and
# drives the chain through cmd/killchain. Rows and limits are in the hook's
# header. The hook writes KEY=VALUE facts to E2E_KILL_RESULT_FILE, and this
# suite turns them into a row-by-row report.
#
# Rows are reported separately, never as one pass/fail. A row is "non
# disponible" when its prerequisite is absent (for example, a lease with no
# escrow record). The suite exits non-zero only when K6 or K7 fails, or when
# suite 70 itself fails before the hook has run.
#
# Precondition: the full Compose stack is up (`make dev-up`), as for suite 70.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# A result file the caller names (suite 90) belongs to the caller: it must
# survive this suite's exit, so the caller can read it. Only a file this suite
# made itself is removed by its cleanup.
if [[ -n "${E2E_KILL_RESULT_FILE:-}" ]]; then
  result_file="$E2E_KILL_RESULT_FILE"
else
  result_file="$(mktemp)"
  register_cleanup "rm -f '$result_file'"
fi
: >"$result_file"

# Suite 70's full output goes to E2E_LOG_DIR and is never deleted.
log_dir="${E2E_LOG_DIR:-${TMPDIR:-/tmp}/openinfra-e2e-logs/$E2E_RUN_ID}"
mkdir -p "$log_dir"
sub70_log="$log_dir/suite-70.log"

log "running suite 70 with the K6/K7 hook; log: $sub70_log"
set +e
E2E_SUITE70_HOOK="$repo_root/tests/e2e/lib/kill_k6_k7_hook.sh" \
E2E_HOOK_RESULT_FILE="$result_file" \
  bash "$repo_root/tests/e2e/suites/70-agent-spec-delivery.sh" >"$sub70_log" 2>&1
sub70_rc=$?
set -e
if [[ $sub70_rc -eq 0 ]]; then sub70_status="pass"; else sub70_status="fail"; fi
echo "SUITE70_STATUS=$sub70_status" >>"$result_file"
if [[ "$sub70_status" == "fail" ]]; then
  echo "----- suite 70 FAILED (exit $sub70_rc); last 100 lines of $sub70_log -----" >&2
  tail -n 100 "$sub70_log" >&2 || true
  echo "----- end of suite 70 output -----" >&2
fi

# shellcheck source=tests/e2e/lib/k67_results.sh
. "$repo_root/tests/e2e/lib/k67_results.sh"
k6_status="$(k67_fact "$result_file" K6_STATUS)"; k6_note="$(k67_fact "$result_file" K6_NOTE)"
k7_status="$(k67_fact "$result_file" K7_STATUS)"; k7_note="$(k67_fact "$result_file" K7_NOTE)"
# A missing fact is a failure, never a success: the hook must write both rows.
[[ -n "$k6_status" ]] || { k6_status="fail"; k6_note="le hook n'a écrit aucun résultat K6 (suite 70 arrêtée avant le hook, ou hook en échec) ; journal : $sub70_log"; }
[[ -n "$k7_status" ]] || { k7_status="fail"; k7_note="le hook n'a écrit aucun résultat K7 (suite 70 arrêtée avant le hook, ou hook en échec) ; journal : $sub70_log"; }

report_dir="${E2E_REPORT_DIR:-$repo_root/tests/e2e/reports}"
mkdir -p "$report_dir"
report_file="$report_dir/k6-k7-$E2E_RUN_ID.md"
{
  echo "# K6 and K7 report (issue #338, ADR-043 §2)"
  echo
  echo "- Run: \`$E2E_RUN_ID\`"
  echo "- Suite 70 (lease, delivery, stop with the CP down): $sub70_status"
  echo
  echo "| Row | Statut | Détail |"
  echo "|---|---|---|"
  echo "| K6 | $k6_status | $k6_note |"
  echo "| K7 | $k7_status | $k7_note |"
} >"$report_file"
cat "$report_file"
log "report written to $report_file"

if [[ "$k6_status" == "fail" || "$k7_status" == "fail" ]]; then
  fail "K6 or K7 failed -- see $report_file and $sub70_log"
fi
log "no exercised row failed (K6: $k6_status, K7: $k7_status)"
