#!/usr/bin/env bash
# Suite 88: ADR-049 Amendment 6 -- a provider and a validator each change their
# signing key on a live chain, keep their account, and go on being paid and
# scoring.
#
# Validator, with the Control Plane up (its daemon reads Agent endpoints there):
#   1. a fresh validator key: funded, registered;
#   2. `networkvalidator rotate-key`;
#   3. a daemon run with the new key, beside the three of the dev stack: its
#      evidence for the Compose Agent is on chain with a score above zero, and
#      that round closes as final;
#   4. `status` and `request-exit` signed with the new key: the chain answers for
#      the first account, and takes a call from the new key on its behalf.
#
# Provider, with the Control Plane stopped (rotate-key refuses to run behind one):
#   5. a fresh Agent identity: funded, registered, verified by governance,
#      bonded and activated, as in suite 85;
#   6. `agent-cli rotate-key` -- it returns only once the finalized chain shows
#      the new key;
#   7. a second `agent-cli rotate-key` -- this one is submitted by the first new
#      key, through Keys.act_as, so it proves that key acts for the account.
#
# Payment:
#   8. suite 70 with E2E_SUITE70_ROTATE_KEY=1: an Agent changes its key, then
#      deploys a tenant's workload and is charged for it by a partial statement
#      and by its closing statement, both signed by the new key. Not waited for:
#      the 30 minutes after which a charge is moved to the provider's balance;
#      that step reads no key.
#
# The exit in step 4 takes the fresh validator out of the active set again, so
# the dev stack keeps its three validators.
#
# Precondition: the full Compose stack is up (`make dev-up`). About 30 minutes,
# most of it validator rounds.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
agent_dir="$work_dir/agent"
mkdir -p "$agent_dir"

# -- validator ---------------------------------------------------------------

validator_bin="$work_dir/networkvalidator"
go build -C "$repo_root/control-plane" -o "$validator_bin" ./cmd/networkvalidator \
  || fail "could not build networkvalidator"

old_key_file="$work_dir/validator-old.pem"
new_key_file="$work_dir/validator-new.pem"
(umask 077 && openssl genpkey -algorithm ed25519 -out "$old_key_file" \
  && openssl genpkey -algorithm ed25519 -out "$new_key_file") \
  || fail "could not generate the validator keys"
validator_account="$(openssl pkey -in "$old_key_file" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
[[ "$validator_account" =~ ^[0-9a-f]{64}$ ]] || fail "could not derive the validator account"

rpc_url="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
SUBSTRATE_RPC_URL="$rpc_url" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$validator_account:rotation-validator" >/dev/null \
  || fail "could not fund the rotating validator"

# Runs one networkvalidator command with the key in $1. Sets last_out.
validator_step() {
  local key_file="$1"
  shift
  if ! last_out="$(SUBSTRATE_RPC_URL="$rpc_url" VALIDATOR_SIGNER_KEY_FILE="$key_file" \
      "$validator_bin" "$@" 2>&1)"; then
    fail "networkvalidator $1 failed: $last_out"
  fi
  log "networkvalidator $1: $last_out"
}

# Waits until `status`, signed with the key in $1, shows the line $2.
wait_validator_status() {
  local deadline=$((SECONDS + 90)) status
  while true; do
    # Read whole before matching: `status` prints more lines after further
    # reads, and a pipe closed by grep would fail it under pipefail.
    status="$(SUBSTRATE_RPC_URL="$rpc_url" VALIDATOR_SIGNER_KEY_FILE="$1" \
      "$validator_bin" status 2>&1)" || true
    grep -qx "$2" <<<"$status" && return 0
    ((SECONDS < deadline)) || fail "the validator status never showed '$2': $status"
    sleep 3
  done
}

validator_step "$old_key_file" register 1000
wait_validator_status "$old_key_file" "status: ACTIVE"
validator_step "$old_key_file" rotate-key "$new_key_file"
wait_validator_status "$new_key_file" "status: ACTIVE"

# -- the new key scores -------------------------------------------------------

dashboard_url="${E2E_DASHBOARD_URL:-http://127.0.0.1:8080}"
"${compose[@]}" up -d networkvalidator networkvalidator-2 networkvalidator-3 >&2 \
  || fail "could not start the three dev validators"
provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://provider-agent:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]')"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "the Compose Agent is not registered: nothing to score"

daemon_dir="$work_dir/validator-daemon"
(umask 077 && mkdir -p "$daemon_dir" && cp "$new_key_file" "$daemon_dir/key.pem") \
  || fail "could not prepare the rotated validator's key for its daemon"
daemon_name="e2e-rotated-validator-$$-$RANDOM"
register_cleanup "docker rm -f $daemon_name >/dev/null 2>&1 || true"
"${compose[@]}" run -d --no-deps --name "$daemon_name" --user "$(id -u):$(id -g)" \
  -v "$daemon_dir:/run/e2e-validator:ro" \
  -e VALIDATOR_SIGNER_KEY_FILE=/run/e2e-validator/key.pem \
  networkvalidator run >/dev/null \
  || fail "could not start a daemon with the rotated validator's key"

# A close deletes a round's evidence, so the rounds in which this validator's is
# seen, with a score above zero, are kept in a file until one of them reads as
# closed. (An Agent that refused its challenge would be scored zero.) Any of
# them will do: one seen just before its end may lack the other validators'.
seen_file="$work_dir/scored-rounds"
: >"$seen_file"
note_scores() {
  curl -fsS --max-time 10 "$dashboard_url/api/v1/validator/rounds/$provider_id" 2>/dev/null | python3 -c '
import json, sys
seen = set(open(sys.argv[2]).read().splitlines())
with open(sys.argv[2], "a") as out:
    for dim in json.load(sys.stdin).get("dimensions") or []:
        for r in dim.get("rounds") or []:
            for s in r.get("submissions") or []:
                line = "%d %s" % (r["round"], dim["dimension"])
                if s["validator"].lower().replace("0x", "") == sys.argv[1] and s["score_bps"] > 0 and line not in seen:
                    print("%s: scored %d bps" % (line, s["score_bps"]))
                    out.write(line + "\n")
' "$validator_account" "$seen_file"
}
closed_with_score() {
  curl -fsS --max-time 10 "$dashboard_url/api/v1/validator-scores/$provider_id" 2>/dev/null | python3 -c '
import json, sys
seen = set(open(sys.argv[1]).read().splitlines())
for dim in json.load(sys.stdin).get("dimensions") or []:
    for r in dim.get("rounds") or []:
        line = "%d %s" % (r["round"], dim["dimension"])
        if line in seen and r["status"] == "final" and r["submissions"] >= 3:
            print("round %s, final with %d submissions, score %d bps" % (line, r["submissions"], r["score_bps"]))
            sys.exit(0)
sys.exit(1)
' "$seen_file"
}
log "waiting for a closed round that counts the rotated validator (a round is about 5 minutes)"
closed=""
deadline=$((SECONDS + 1500))
while ((SECONDS < deadline)); do
  noted="$(note_scores)" || true
  [[ -z "$noted" ]] || log "rotated validator, $noted"
  closed="$(closed_with_score)" && break
  sleep 7 # the dashboard allows 10 reads of each kind per minute
done
[[ -n "$closed" ]] || {
  docker logs --tail 60 "$daemon_name" >&2 || true
  fail "no round closed as final with the rotated validator's score within 1500 seconds (its scores seen: $(tr '\n' ';' <"$seen_file"))"
}
log "validator score pass: $closed, the rotated validator's included"
docker rm -f "$daemon_name" >/dev/null 2>&1 || true

validator_step "$new_key_file" request-exit
wait_validator_status "$new_key_file" "status: EXITING"
log "validator pass: account $validator_account kept, its new key asked to exit for it"

# -- provider ----------------------------------------------------------------

"${compose[@]}" stop control-plane >/dev/null \
  || fail "could not stop control-plane"
register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"

(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" init >/dev/null) \
  || fail "agent-cli init failed"
prepare_agent_for_bonded_join "$agent_dir" "rotation-agent" \
  || fail "could not fund, register and verify the rotating provider"

# Runs one agent-cli step in the provider's directory. Sets last_out.
agent_step() {
  if ! last_out="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" "$@" 2>&1)"; then
    fail "agent-cli $* failed: $last_out"
  fi
  log "agent-cli $*: $last_out"
}

agent_step bond
agent_step activate

agent_step account
account="$(tail -n 1 <<<"$last_out")"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account printed no 64-hex account: '$account'"

# Rotates once and sets new_key to the key that now signs for the account.
rotate_provider() {
  agent_step rotate-key
  new_key="$(sed -n "s/^Rotated: the provider account $account is now signed for by the key \([0-9a-f]\{64\}\)\$/\1/p" <<<"$last_out")"
  [[ -n "$new_key" ]] || fail "rotate-key did not report a new key for account $account: $last_out"
}

rotate_provider
first_key="$new_key"
[[ "$first_key" != "$account" ]] || fail "the first rotation kept the account's own key"

rotate_provider
[[ "$new_key" != "$first_key" && "$new_key" != "$account" ]] \
  || fail "the second rotation did not move to a new key"

agent_step account
[[ "$(tail -n 1 <<<"$last_out")" == "$account" ]] || fail "the account changed with the key"
# The commands still read the account's records, not the new key's.
agent_step bond
grep -q 'Already bonded' <<<"$last_out" || fail "bond did not find the account's bond after the rotations: $last_out"
log "provider pass: account $account kept, signed for by $new_key after two rotations"

# -- payment -----------------------------------------------------------------

"${compose[@]}" start control-plane >/dev/null || fail "could not start control-plane again"
wait_service_healthy control-plane 120 || fail "control-plane did not become healthy again"
E2E_SUITE70_ROTATE_KEY=1 bash "$repo_root/tests/e2e/suites/70-agent-spec-delivery.sh" \
  || fail "the payment run with a rotated key failed (suite 70, above)"
log "payment pass: partial and closing statements signed by a rotated key were charged"
