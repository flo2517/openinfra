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
#   - Rows with no existing E2E coverage are reported "non disponible" with
#     the reason. A "non disponible" row is never a pass and never a failure
#     of this suite; the suite exits non-zero only when a row that this
#     suite actually exercises fails. Rows:
#       K1  provider join without the Control Plane: now run as suite 85
#           (register, bond, governance verification, activate, Control Plane
#           stopped). Its own header lists what it does not assert.
#       K5  running and stop by the tenant: workloadctl stop goes through the
#           Control Plane; no tenant-signed stop exists in the suites yet.
#       K6  challenges, proofs, reputation, rewards: no suite drives the
#           validator challenge path (see issue #361) end to end.
#       K7  escrow settlement to the provider: no suite asserts settlement.
#       K8  private networking between workloads of one lease: expected
#           "non disponible" for step 1 (ADR-043 §6): the P2P mesh (#53) is a
#           Stage 2 deliverable, not yet built.
#       K9  reconstruction of workload state by an authorized party: no
#           suite rebuilds state from chain + signed event log.
#
# When ADR-047's slice 5 suite lands, replace the "non disponible" rows for
# K5-K7 and K9 by calling it here instead of duplicating it (issue #338).
#
# Report: one markdown file per run under tests/e2e/reports/ (override with
# E2E_REPORT_DIR), with a line per row. Nightly CI uploads that directory.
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

report_dir="${E2E_REPORT_DIR:-$repo_root/tests/e2e/reports}"
mkdir -p "$report_dir"
report_file="$report_dir/kill-control-plane-$E2E_RUN_ID.md"
sub_log_dir="$(mktemp -d)"
register_cleanup "rm -rf '$sub_log_dir'"

rows=(K1 K2 K3 K4 K5 K6 K7 K8 K9)
declare -A row_status=()
declare -A row_note=()
for r in "${rows[@]}"; do
  row_status[$r]="non disponible"
  row_note[$r]="pas encore couvert par une suite E2E (voir l'en-tête de cette suite)"
done
row_note[K5]="workloadctl stop passe par le Control Plane ; pas d'arrêt signé par le tenant dans les suites"
row_note[K6]="pas de suite qui conduit le chemin de challenge des validateurs (#361) de bout en bout"
row_note[K7]="pas de suite qui vérifie le règlement de l'escrow"
row_note[K8]="attendu à l'étape 1 : le mesh P2P (#53) est une livraison de l'étape 2 (ADR-043 §6)"
row_note[K9]="pas de suite qui reconstruit l'état depuis la chaîne et le journal signé"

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

# Suite 70 is the evidence for K2-K4. Run it as a child process: it owns its
# own fixtures and cleanup trap, and run.sh's contract is one suite per process.
sub_log="$sub_log_dir/suite-70.log"
log "running suite 70 (evidence for K2-K4) with the Control Plane stopped in its body; log: $sub_log"
if bash "$repo_root/tests/e2e/suites/70-agent-spec-delivery.sh" >"$sub_log" 2>&1; then
  sub70_status="pass"
else
  sub70_status="fail"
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

{
  echo "# Kill-Control-Plane report (issue #338, ADR-043 §2)"
  echo
  echo "- Run: \`$E2E_RUN_ID\`"
  echo "- Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "- Suite 85 (evidence K1): $sub85_status"
  echo "- Suite 70 (evidence K2-K4): $sub70_status"
  echo
  echo "| Row | Statut | Détail |"
  echo "|---|---|---|"
  for r in "${rows[@]}"; do
    echo "| $r | ${row_status[$r]} | ${row_note[$r]} |"
  done
} >"$report_file"

cat "$report_file"
log "report written to $report_file"

failed=()
for r in "${rows[@]}"; do
  [[ "${row_status[$r]}" == "fail" ]] && failed+=("$r")
done
if (( ${#failed[@]} > 0 )); then
  fail "row(s) failed: ${failed[*]} -- see $report_file and $sub_log"
fi
log "no exercised row failed; K5-K9 are non disponible, K1-K4 exercised (see report)"
