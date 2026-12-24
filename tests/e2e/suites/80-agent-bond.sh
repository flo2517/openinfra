#!/usr/bin/env bash
# Suite 80: ADR-044 Amendment 1 -- the Agent places its own bond (E2E).
#
# The gap this suite is the E2E half of: ADR-036 §1 gates Verified -> Active
# on a SELF-SERVICE bond, and before this amendment nothing in the system
# ever placed one -- on a fresh chain every provider stayed Verified forever
# (the dev-stack join timeout #303 made explicit). Amendment 1 adds
# bond_stake to the Agent's write set; this suite proves the end-to-end
# promise: a funded, registered provider's Agent places the bond with its
# OWN key and the Control Plane then activates it -- no manual chain step.
#
# The rows, reported row by row at the end per ADR-043 §2's discipline:
#
#   row 1  the funding script's chain-spec guard (Amendment 1 required
#          test 7): fund-dev-providers.sh refuses a chain whose spec is not
#          openinfra-dev / openinfra-local. Proven against a fake JSON-RPC
#          chain reporting a FOREIGN spec name: the script must refuse
#          BEFORE any funds move (the fake chain's request log shows only
#          system_health + system_chain -- never a funding RPC). This row
#          needs no stack; it runs inside the suite so a full-matrix run
#          carries it. (Also proven standalone in this PR's authoring
#          environment -- see the PR body.)
#
#   row 2  the amendment's end-to-end promise (required test 8): a FRESH
#          disposable provider Agent -- init, chain source pointed at the
#          dev stack's node, account printed with `agent-cli account` --
#          funded by fund-dev-providers.sh against the LIVE dev chain, then
#          joined: the Control Plane registers and verifies (sudo,
#          unchanged), hits the bond precondition, the Agent bonds with its
#          own key (the join flow's bond step, ADR-044 Amendment 1 rule 4),
#          and the Control Plane activates once it reads the finalized bond
#          (PR #303's gate -- ACTIVE is only reachable WITH a bond at or
#          above MinProviderStake, so the suite's ACTIVE assertion IS the
#          bond assertion at the end state). No manual step between funding
#          and ACTIVE. Asserted: the funding script succeeds against the
#          live chain (the chain-spec guard's positive control), join
#          reports Provider ACTIVE, and the join's log carries EXACTLY ONE
#          bond_stake submission (required test 1's E2E counterpart -- a
#          double bond would show up as two, and fail here).
#
# Infra gating (the honest kind, per suites 00/10/20/60's precedent):
# row 2 needs the FULL stack (make dev-up) AND a Control Plane at PR #303
# or newer -- the typed ErrActivationBondRequired / FailedPrecondition the
# join flow keys on is #303's; against an older Control Plane the join
# fails with the pre-#303 unbounded-wait shape (a timeout, not the bond
# precondition) and this suite cannot prove anything. Row 2 was WRITTEN
# AND GATED in #306; issue #305 ran it for real against a current stack
# (main at #306 + the dev-up funding wiring) -- the captured rows are in
# that PR's body. Row 1 and the script's local refusal proof run anywhere.
# CI's e2e-migrations job runs only suite 30; the full
# matrix, suite 80 included, runs locally against a live, current stack --
# the same posture as every other suite here.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane provider-agent

substrate_rpc_url="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"

# --- row 1: the funding script refuses a foreign chain spec (test 7) -------
# A fake JSON-RPC chain that answers system_health (so the script's health
# wait passes) but reports a FOREIGN spec name through system_chain. The
# script must refuse before any funds move; the fake chain's request log
# proves it never reached a funding RPC.
fake_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$fake_dir\""
fake_log="$fake_dir/requests.log"
fake_port_file="$fake_dir/port"
: >"$fake_log"
cat >"$fake_dir/fake-chain.py" <<'PYEOF'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
log, chain_name, port_file = sys.argv[1], sys.argv[2], sys.argv[3]
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        try:
            method = json.loads(body).get("method", "")
        except json.JSONDecodeError:
            method = ""
        with open(log, "a") as f:
            f.write(method + "\n")
        result = {"peers": 0} if method == "system_health" else (chain_name if method == "system_chain" else None)
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *args):
        pass
server = HTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
PYEOF
python3 "$fake_dir/fake-chain.py" "$fake_log" "Polkadot Local" "$fake_port_file" &
fake_pid=$!
register_cleanup "kill $fake_pid >/dev/null 2>&1 || true; wait $fake_pid 2>/dev/null || true"
wait_until 10 1 "fake chain to write its port" test -s "$fake_port_file" \
  || fail "the fake chain never started"
fake_port="$(cat "$fake_port_file")"

set +e
refusal_output="$(SUBSTRATE_RPC_URL="http://127.0.0.1:$fake_port" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:suite80-row1" 2>&1)"
refusal_code=$?
set -e
[[ "$refusal_code" -ne 0 ]] || fail "fund-dev-providers.sh ACCEPTED a foreign chain spec (exit 0) -- Amendment 1 rule 5's guard is broken"
grep -q "REFUSING" <<<"$refusal_output" || fail "the refusal did not name itself: $refusal_output"
grep -q "openinfra-dev" <<<"$refusal_output" || fail "the refusal did not name the allowed specs: $refusal_output"
# No funding RPC ever reached the fake chain: only the health wait and the
# spec-name read. (A funding attempt would show up as any other method.)
if grep -vqE '^(system_health|system_chain)$' "$fake_log"; then
  fail "the fake chain saw RPCs beyond the guard's own reads: $(cat "$fake_log")"
fi
log "Row 1 passed: the funding script refuses a foreign chain spec before moving funds (test 7)"

# --- row 2: fresh provider, funded by the script, joined to ACTIVE ---------
# (gated on a #303-or-newer Control Plane -- see the header's infra note)
work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""
(
  cd "$work_dir"
  "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null
)

# The Agent's chain account (its identity key's public half): the account
# the funding script funds and the Agent bonds from.
account="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" account)"
[[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account did not print a 64-hex account: '$account'"

# Point the join's bond step at the dev stack's own node (the operator's
# own-node source, loopback -- ADR-044 §1 source 2; fast, no light-client
# sync for a one-shot bond). chain_mode stays `off`: the join flow's bond
# is the operator-initiated one-shot (Amendment 1 rule 3's second entry
# point), and an off-mode Agent bonding through join is exactly the
# promise this row carries. Every sed is grep-verified (the
# start_chain_mode_agent discipline): a config drift fails loudly here.
(
  cd "$work_dir"
  sed -i "s/^  source: light_client$/  source: operator_node/" config.yaml
  sed -i "s|^  operator_node_endpoint: ''$|  operator_node_endpoint: '$substrate_rpc_url'|" config.yaml
  grep -q "^  source: operator_node$" config.yaml || { echo "config.yaml: chain source was not flipped" >&2; exit 1; }
  grep -q "^  operator_node_endpoint: '$substrate_rpc_url'$" config.yaml || { echo "config.yaml: operator endpoint was not set" >&2; exit 1; }
)

# Fund through the REAL script against the LIVE dev chain: the chain-spec
# guard's positive control (the script must accept openinfra-dev) and
# Amendment 1 rule 5's dev funding path in one step.
fund_output="$("$repo_root/deployments/scripts/fund-dev-providers.sh" "$account:suite80-row2")" \
  || fail "fund-dev-providers.sh failed against the live dev chain: $fund_output"
grep -q "chain spec guard passed" <<<"$fund_output" || fail "the funding script did not pass its own chain-spec guard: $fund_output"
grep -q "funded" <<<"$fund_output" || fail "the funding script did not report funding: $fund_output"
log "Row 2a passed: the funding script funded $account against the live dev chain"
register_cleanup "withdraw_agent_offer \"$work_dir\""

# ADR-049 Amendment 3: the Control Plane verifies nothing. The Agent registers
# with its OWN key, then the validators verify the provider through a governance
# proposal (`controlplane-admin verify-provider`, the dev validators' keys) --
# both BEFORE the join, which then finds a Verified provider with no bond.
register_and_verify_agent_provider "$work_dir" "$account" \
  || fail "could not register the Agent's provider and verify it through governance"
log "Row 2a' passed: the provider registered itself and the validators verified it by governance"

# Join: the provider is already Registered and Verified (above); the join hits the
# bond precondition, the Agent bonds, then activates with its OWN key (the Control
# Plane only waits), and the retry completes. The join's own log
# (tracing -> stderr, captured here) carries the bond submission lines.
# Outer retries follow agent_join_with_retry's rationale (a client-side
# timeout does not mean nothing was submitted server-side; wait out one
# reconciler interval before retrying against the serialization race),
# with a per-attempt timeout that covers the INNER bounded retry loop
# (5 attempts x [CompleteJoin 30s + bond finality wait + backoff]).
join_log="$work_dir/join.log"
: >"$join_log"
provider_id=""
eval "$(agent_client_tls_env)"
for attempt in 1 2 3; do
  if (cd "$work_dir" && timeout 150s "$E2E_BIN_DIR/agent-cli" join >>"$join_log" 2>&1); then
    break
  fi
  log "suite 80 join attempt $attempt/3 failed or timed out (see $join_log)"
  [[ "$attempt" -lt 3 ]] || fail "join did not succeed after 3 attempts; join log tail: $(tail -20 "$join_log")"
  sleep 20
done
provider_id="$(sed -n 's/^Provider ACTIVE: //p' "$join_log" | tail -1)"
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "join did not report a valid provider_id (ACTIVE is only reachable WITH a finalized bond -- PR #303's gate); join log tail: $(tail -20 "$join_log")"
register_cleanup "redis_exec DEL \"openinfra:heartbeat:$provider_id\" >/dev/null 2>&1 || true"
register_cleanup "psql_exec \"DELETE FROM provider_chain_registrations WHERE provider_id='$provider_id'; DELETE FROM provider_join_completions WHERE provider_id='$provider_id'; DELETE FROM provider_join_challenges WHERE provider_id='$provider_id'; DELETE FROM providers WHERE provider_id='$provider_id';\" >/dev/null 2>&1 || true"
log "Row 2b passed: provider $provider_id reached ACTIVE with no manual step (test 8)"

# Exactly ONE bond_stake submission across the whole join: required test 1's
# E2E counterpart. A double bond (the named cross-process residual) would
# show up as two submissions here and fail the suite.
bond_submissions="$(grep -c "bond_stake submitted" "$join_log" || true)"
[[ "$bond_submissions" -eq 1 ]] || fail "expected exactly one bond_stake submission, found $bond_submissions (join log: $join_log)"
log "Row 2c passed: exactly one bond_stake submission (test 1's E2E counterpart)"

log "Suite 80 passed: ADR-044 Amendment 1's end-to-end promise holds"
# proof run B: comment-only change (cache key must not change)
