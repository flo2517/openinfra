#!/usr/bin/env bash
# Suite 85: issue #338, ADR-043 §2 row K1 -- a provider joins the network with
# the Control Plane STOPPED, using only its own key and a chain node.
#
# Flow, with the Control Plane down for the whole body (restored in cleanup):
#
#   1. a fresh Agent identity, funded from the dev funder (the dev-chain
#      funding script, the same one suite 80 uses);
#   2. `agent-cli register` -- the Agent's own register_provider (ADR-049
#      stage D, #420);
#   3. `agent-cli bond` -- the Agent's own bond_stake (ADR-044 Amendment 1);
#   4. the verification the chain requires (ADR-049 Amendment 3, #337 PR 2):
#      `controlplane-admin verify-provider` proposes set_status(Verified) and
#      votes it through three dev validators, waits out the fast-governance
#      timelock on the finalized head, executes it, and reads the status back;
#   5. `agent-cli activate` -- the Agent's own bond-gated activate(); the CLI
#      reports "Activated" or "Already active" only after it re-reads Active
#      from finalized state.
#
# Honest limits of this suite:
#
#   - Step 4 is NOT the Control Plane: controlplane-admin is a dev harness that
#     signs as the three dev validators (the chain keeps its validators, per
#     ADR-043 §3's K1 note). It is still a tool living in the Control Plane's
#     Go module, so a reviewer should confirm that a production verification
#     runs on validator hardware, not through this binary.
#   - Offer announcement (K1's "announces an offer") is not asserted here. The
#     Agent publishes its own offer on its daemon's chain loop (#407), which
#     this one-shot suite does not start.
#   - Needs the dev stack's node built with `fast-governance` (the compose
#     default) and the three dev validators registered Active by
#     bootstrap-network-validators.sh.
#   - Not run in this sandbox: it needs Docker and the live dev chain. It has
#     only been syntax-checked here; the first live run is the evidence.
#
# Precondition: the dev chain is up (`make dev-up`). The Control Plane may be
# running or not; this suite stops it and cleanup restores it.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up blockchain-node

# The kill: the Control Plane must not be running for any step below.
if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx control-plane; then
  "${compose[@]}" stop control-plane >/dev/null \
    || fail "could not stop control-plane -- K1 needs it down"
  register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
fi
log "control-plane STOPPED for the K1 body (cleanup restores it)"

work_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$work_dir\""

(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" init --chain-mode off >/dev/null) \
  || fail "agent-cli init failed for the K1 provider"
prepare_agent_for_bonded_join "$work_dir" "k1-agent" \
  || fail "could not fund and point the K1 provider at the dev node"

agent_account="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" account)"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "agent-cli account printed no 64-hex account: '$agent_account'"

# Runs one agent-cli step in the K1 provider's directory. Sets last_out.
agent_step() {
  local step="$1"
  if ! last_out="$(cd "$work_dir" && "$E2E_BIN_DIR/agent-cli" "$step" 2>&1)"; then
    fail "agent-cli $step failed for the K1 provider $agent_account: $last_out"
  fi
  log "agent-cli $step: $last_out"
}

agent_step register
agent_step bond

# ADR-049 Amendment 3: the validators verify the provider. Same three dev
# validator keys the Makefile's dev-up uses.
validator_dir="$repo_root/deployments/local/validators"
for key in validator-key.pem validator-2-key.pem validator-3-key.pem; do
  [[ -f "$validator_dir/$key" ]] || fail "missing dev validator key $validator_dir/$key -- run make dev-up"
done
if ! verify_out="$(cd "$repo_root/control-plane" && \
    SUBSTRATE_RPC_URL="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}" \
    "$E2E_BIN_DIR/controlplane-admin" verify-provider "$agent_account" \
      --validator-key "$validator_dir/validator-key.pem" \
      --validator-key "$validator_dir/validator-2-key.pem" \
      --validator-key "$validator_dir/validator-3-key.pem" 2>&1)"; then
  fail "governance verification of the K1 provider failed: $verify_out"
fi
log "governance verification: $verify_out"

agent_step activate
grep -qE '^(Activated|Already active)' <<<"$last_out" \
  || fail "activate did not report Active from finalized state: $last_out"

if "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx control-plane; then
  fail "control-plane was running during K1 -- the row would not prove a no-CP join"
fi

log "K1 pass: provider $agent_account registered, bonded, verified by governance and activated with the Control Plane stopped"
