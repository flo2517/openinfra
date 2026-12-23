#!/usr/bin/env bash
# Suite 94: a real Network Validator round with three validators (E2E).
#
# Gap: the default stack runs one Network Validator, below MinQuorum=3, so no
# suite ever ran a validator round end to end (submit, close, score). This
# suite starts the three validator daemons (networkvalidator, -2, -3; the
# multi-node services are started by name, so COMPOSE_PROFILES is not needed),
# then checks two things, using the procedure of PR #663 (063ebe6):
#
#   row 1  a full round: a round after the start closes as final with all
#          three validators' submissions, read from the validator-scores
#          closed-round history.
#   row 2  a round with validator-3 stopped after its vote: once validator-3's
#          submission for a later round is on chain, its daemon is stopped. The
#          round closes with that vote and must close as final with at least
#          three submissions, validator-3's included.
#
# Reads go through the dashboard (validator/health, validator/rounds and
# validator-scores), so no new read path is needed. Round length is the
# chain's runtime constant; the timeouts are sized for a few rounds.
set -euo pipefail

suite_name="94-validator-round"
dashboard_url="${E2E_DASHBOARD_URL:-http://127.0.0.1:8080}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
validator_dir="$repo_root/deployments/local/validators"

log() { printf '[%s] %s\n' "$suite_name" "$*" >&2; }
fail() { printf '[%s] FAIL: %s\n' "$suite_name" "$*" >&2; exit 1; }

compose=(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml")
v3_hex="$(tr -d '[:space:]' <"$validator_dir/validator-3-public.hex" | sed 's/^0x//' | tr 'A-F' 'a-f')"
[[ -n "$v3_hex" ]] || fail "validator-3 public key missing under $validator_dir (run make dev-up)"

# Restart validator-3 however the suite ends, so later suites see three validators.
trap '"${compose[@]}" start networkvalidator-3 >/dev/null 2>&1 || true' EXIT

log "starting the three Network Validator daemons"
"${compose[@]}" up -d networkvalidator networkvalidator-2 networkvalidator-3 >&2

active_validators() {
  curl -fsS "$dashboard_url/api/v1/validator/health" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["active_count"])'
}
deadline=$((SECONDS + 300))
until (( $(active_validators 2>/dev/null || echo 0) >= 3 )); do
  (( SECONDS < deadline )) || fail "fewer than 3 active validators after 300s"
  sleep 5
done
log "active validators: $(active_validators)"

# The provider with the most recent registration on the dev stack is the one
# the validators challenge; every validator is assigned to it independently.
provider_id="$(docker compose --env-file "$repo_root/.env" -f "$repo_root/deployments/docker-compose.yml" \
  exec -T postgres psql -U openinfra -d openinfra -tAc \
  "SELECT provider_id FROM providers ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]')"
[[ -n "$provider_id" ]] || fail "no provider registered on the dev stack to challenge"
log "challenging provider $provider_id"

rounds_url="$dashboard_url/api/v1/validator/rounds/$provider_id"
scores_url="$dashboard_url/api/v1/validator-scores/$provider_id"

# Closed rounds with their submission counts, one "round status submissions" per line.
closed_rounds() {
  curl -fsS "$scores_url" 2>/dev/null | python3 -c '
import json, sys
doc = json.load(sys.stdin)
seen = {}
for dim in doc.get("dimensions", []):
    for r in dim.get("rounds", []):
        seen[r["round"]] = (r["status"], r["submissions"])
for rnd in sorted(seen):
    status, subs = seen[rnd]
    print(rnd, status, subs)
'
}

start_round="$(curl -fsS "$rounds_url" | python3 -c 'import json,sys; print(json.load(sys.stdin)["current_round"])')"
log "current round at start: $start_round"

# row 1: a full round, closed after the suite started, with three submissions.
log "waiting for a full round (three submissions, final) after round $start_round"
full_round=""
deadline=$((SECONDS + 1200))
while (( SECONDS < deadline )); do
  full_round="$(closed_rounds 2>/dev/null | awk -v s="$start_round" '$1 > s && $2 == "final" && $3 >= 3 {print $1; exit}' || true)"
  [[ -n "$full_round" ]] && break
  sleep 10
done
[[ -n "$full_round" ]] || fail "no round after $start_round closed as final with 3 submissions within 20 minutes"
log "row 1 PASS: round $full_round closed final with 3 submissions"

# row 2: stop validator-3 after its vote for a later round is on chain, so the
# round closes with that vote.
log "waiting for validator-3's submission on a round after $full_round"
stop_round=""
deadline=$((SECONDS + 1200))
while (( SECONDS < deadline )); do
  stop_round="$(curl -fsS "$rounds_url" 2>/dev/null | python3 -c '
import json, sys
doc = json.load(sys.stdin)
target = sys.argv[1]
after = int(sys.argv[2])
for dim in doc.get("dimensions", []):
    for r in dim.get("rounds", []):
        if r["round"] > after and any(
            s["validator"].lower().replace("0x", "") == target for s in r.get("submissions", [])
        ):
            print(r["round"]); sys.exit(0)
' "$v3_hex" "$full_round" || true)"
  [[ -n "$stop_round" ]] && break
  sleep 2
done
[[ -n "$stop_round" ]] || fail "validator-3's submission for a round after $full_round never showed in the open rounds"
log "validator-3 has submitted for round $stop_round; stopping networkvalidator-3"
"${compose[@]}" stop networkvalidator-3 >&2

log "waiting for round $stop_round to close with validator-3 stopped"
deadline=$((SECONDS + 1200))
stopped_result=""
while (( SECONDS < deadline )); do
  stopped_result="$(closed_rounds 2>/dev/null | awk -v r="$stop_round" '$1 == r {print $2, $3}' || true)"
  [[ -n "$stopped_result" ]] && break
  sleep 10
done
[[ -n "$stopped_result" ]] || fail "round $stop_round did not close within 20 minutes after validator-3 was stopped"
read -r stopped_status stopped_subs <<<"$stopped_result"
[[ "$stopped_status" == "final" && "$stopped_subs" -ge 3 ]] \
  || fail "round $stop_round closed as '$stopped_status' with $stopped_subs submissions; expected final with at least 3"
log "row 2 PASS: round $stop_round closed final with $stopped_subs submissions, validator-3's included, after validator-3 was stopped"

log "PASS: full round $full_round and round $stop_round (validator-3 stopped after its vote) both closed final"
