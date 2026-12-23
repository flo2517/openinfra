#!/usr/bin/env bash
# Shared delivery fixture for the ADR-045 pull-mode suites (70 and 76). Sourced,
# never run. Moved verbatim from suite 70 (PR #430's version): the tools build, the
# candidate-set fixture, the chain spec, the mailbox, the pull-mode Agent in its own
# placement zone (zone_70), the on-chain offer wait, the Control Plane stop, and the
# tenant's funding. Callers must already have set repo_root, chain_rpc, compose and
# the helpers from common.sh.
# E2E_AGENT_MAILBOX_URL (empty by default) points the Agent at another mailbox,
# such as a counting forwarder, without changing the fixture's own mailbox.
# --- the suite's tools: mailbox, tenantctl, specseal ------------------------
# Built into $E2E_BIN_DIR like chainverify (ensure_chainverify_tool's idiom):
# only suites that need them pay the build.
if [[ ! -x "${E2E_BIN_DIR:-}/mailbox" || ! -x "${E2E_BIN_DIR:-}/tenantctl" || ! -x "${E2E_BIN_DIR:-}/specseal" ]]; then
  if [[ -z "${E2E_BIN_DIR:-}" ]]; then
    E2E_BIN_DIR="$(mktemp -d)"
    export E2E_BIN_DIR
    register_cleanup "rm -rf \"$E2E_BIN_DIR\""
  fi
  log "building the delivery E2E tools (mailbox, tenantctl, specseal) into $E2E_BIN_DIR"
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/specseal" ./tools/specseal )
fi

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- fixture: a deterministic candidate set (suite 60's pattern) -------------
# Every always-on Compose provider is stopped for the suite's duration; the
# suite's disposable Agent is the only schedulable candidate (the chain picks
# the provider -- rank.go is not steerable from a suite).
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null \
    || fail "could not stop $svc -- the suite's candidate-set fixture needs it down"
  svc_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://${svc}:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
  if [[ "$svc_provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    wait_until 120 5 "provider $svc's heartbeat TTL expires (drops it from the schedulable directory)" \
      heartbeat_ttl_expired "$svc_provider_id" \
      || fail "provider $svc's heartbeat never expired after stop -- is it really stopped?"
  fi
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for this suite: ${stopped_services[*]} (cleanup restores them)"
fi

# --- the chain spec (suite 60's pattern: the dev stack's own chain) ----------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id (see the helper's message)"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed (needs the running node image + the dev sudo key from make dev-up)"
log "chain spec exported (openinfra-dev, boot peer $peer_id)"

# --- the mailbox: the suite's delivery channel (ADR-045 §4) ------------------
mailbox_port=28081
mailbox_log="$test_dir/mailbox.log"
( "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
  >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
# Readiness: the mailbox answers 404 for an unknown lease (its real answer
# -- curl -f would fail on it, so the status code is checked, not the exit).
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"
log "mailbox listening on 127.0.0.1:${mailbox_port}"

# --- the disposable PULL-mode Agent (joins through the CP, then the CP stops) --
agent_dir="$(mktemp -d)"
agent_port=50130
# Placement zone (suite 60's approach): the chain picks any Active candidate
# with capacity, and stopped Compose providers stay on chain. Without a zone the
# tenant's lease can land on another provider, and this pull Agent only discovers
# leases naming its own account. A per-run zone limits the candidate set to it.
zone_70="e2e-70-$(date +%s)-$RANDOM"
provider_id="$(E2E_AGENT_ZONE="$zone_70" start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "${E2E_AGENT_MAILBOX_URL:-http://127.0.0.1:${mailbox_port}}")" \
  || fail "pull agent failed to join/start"
log "pull agent joined as $provider_id (chain_mode: pull, mailbox http://127.0.0.1:${mailbox_port}, port $agent_port)"

# The Agent's encryption key must be on chain before any v2 workload can be
# scheduled to it (eligibility, ADR-045 §3): the startup publication loop
# logs the published/already-published line. Bounded at 120 s (the loop
# retries every 30 s until the finalized chain carries the key).
wait_until 120 2 "the Agent's encryption key publication (start.log)" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the Agent never published its encryption key (see $agent_dir/start.log) -- without it the chain will not schedule v2 workloads to it (ADR-045 §3 eligibility)"
log "the Agent's encryption key is published (set_encryption_key, ADR-045 §3)"

# --- the Agent's on-chain resource offer (row 1's candidate prerequisite) ----
# The on-chain scheduling path's candidate set is pallet-scheduling's
# SchedulableProviders mirror scored through the runtime's
# SchedulingCandidateBridge, which reads pallet-resource-market's Offers: a
# provider WITHOUT an on-chain offer is not a candidate at all (and a v2
# workload additionally skips providers without a published encryption key
# -- the always-on compose Agent's chain_mode is off, so it is exactly that
# provider). The Control Plane's resourcemarket reconciler announces each
# schedulable provider's offer on its 30s tick -- so the offer must be
# allowed to LAND before the Control Plane stops: the first live run of this
# suite after the #281 flag wiring submitted into that window and row 1
# reverted NoEligibleProvider (the decision never finalized; tenantctl's
# wait timed out). The wait reads the chain directly (chainverify offer) --
# the offer, like the registration and the bond, is one of "the chain's
# eligibility facts" this suite's header names; no Control Plane behaviour
# is mocked or altered, and the submission that follows still runs with the
# Control Plane STOPPED (row 1's AC, below).
agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "could not derive the pull agent's chain account (agent-cli account in $agent_dir)"
[[ "$agent_chain_account" =~ ^[0-9a-f]{64}$ ]] || fail "the pull agent's chain account is not 64-hex: '$agent_chain_account'"
wait_until_reporting 180 5 "the pull agent's on-chain resource offer (the Control Plane's resourcemarket reconciler announces it on its 30s tick -- without it the agent is not a scheduling candidate and row 1 reverts NoEligibleProvider)" --fatal 3 -- \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_chain_account" \
  || fail "the pull agent's on-chain resource offer never landed within 180s (account $agent_chain_account) -- check the Control Plane's resourcemarket reconciler (docker compose logs control-plane); row 1's submission would revert NoEligibleProvider without it"
log "the pull agent's on-chain resource offer is present (the candidate fact row 1's submission needs)"

# --- THE AC: stop the Control Plane ------------------------------------------
# From here on, NOTHING in the flow touches the Control Plane: the tenant
# signs schedule_workload themselves (they become the lease's consumer),
# the mailbox is the suite's own process, the Agent polls the chain directly
# (light client) and deploys locally, and the confirmation rides the
# Agent's own p2p channel. The CP is restored by cleanup.
"${compose[@]}" stop control-plane >/dev/null \
  || fail "could not stop control-plane -- the suite's central AC (no Control Plane running) needs it down"
register_cleanup "${compose[*]} start control-plane >/dev/null 2>&1 || true"
log "control-plane STOPPED for this suite (the AC: submission with no Control Plane running; cleanup restores it)"

# A wallet for the tenant (a fresh Ed25519 seed -- the tenant's own identity,
# never the bridge's: ADR-045 §1's "a Portal never signs for the tenant").
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"

# The tenant's operational float BEFORE its first submit (owner decision
# 2026-12-09, B2 option 1 -- ADR-044 Amendment 1 rule 5: the Control Plane
# never funds a provider, and a tenant has no join flow to fund at): the
# explicit dev funding script, which accepts ANY account (the tenant's
# account IS its wallet seed's public half -- `tenantctl account`, the same
# contract as `agent-cli account` in suite 80). ADR-046 §2: schedule_workload
# pays its fee up front + holds the scheduling deposit; an unfunded tenant's
# submission is refused at validation (Payment / InsufficientDepositFunds --
# never silent). The Control Plane is STOPPED at this point by design (the
# suite's central AC) and the script does not need it: it talks to the chain
# node directly (controlplane-admin fund-account + the bridge key), and its
# chain-spec guard passes on openinfra-dev.
tenant_account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$tenant_seed")" \
  || fail "tenantctl account failed for the tenant wallet"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "tenantctl account did not print a 64-hex account: '$tenant_account'"
tenant_fund_output="$(SUBSTRATE_RPC_URL="$chain_rpc" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite70-tenant" 2>&1)" \
  || fail "fund-dev-providers.sh failed for the tenant ($tenant_account): $tenant_fund_output"
grep -q "chain spec guard passed" <<<"$tenant_fund_output" || fail "the funding script did not pass its own chain-spec guard: $tenant_fund_output"
grep -q "funded" <<<"$tenant_fund_output" || fail "the funding script did not report funding: $tenant_fund_output"
log "tenant funded ($tenant_account) via fund-dev-providers.sh"
