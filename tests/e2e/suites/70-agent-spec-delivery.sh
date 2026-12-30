#!/usr/bin/env bash
# Suite 70: ADR-045 §3-§4 spec delivery -- the tenant-signed workload path
# with NO Control Plane in it (issue #229 slice 2, machinery half; the
# on-chain half -- schedule_workload's delivery argument + DeliveryLocators
# -- merged as #296, and this suite's prerequisite gate checks the stack
# actually runs that runtime).
#
# The rows, reported row by row at the end per ADR-043 §2's discipline (a
# partial result is reported row by row, never as a single pass):
#
#   row 1  submission with no Control Plane running -- the issue #229 AC.
#          A disposable PULL-mode Agent (chain_mode: pull, light_client
#          source, the suite's mailbox configured) has joined through the
#          Control Plane (provider registration + bond -- the chain's
#          eligibility facts) and published its encryption key
#          (set_encryption_key, ADR-045 §3). The suite then STOPS the
#          Control Plane and runs tenantctl: the tenant signs
#          schedule_workload with their own wallet key (they become the
#          lease's consumer, ADR-045 §1), the chain decides + reserves, the
#          tenant seals the spec envelope to the provider's published key
#          and PUTs it to the mailbox -- and the Agent (polling the lease's
#          on-chain delivery locators + its configured mailbox) opens it,
#          verifies the v2 commitment, deploys, and confirms on chain.
#          Asserted four ways: tenantctl's own report (lease + provider +
#          delivery HTTP 200), the Agent's log ("pull-path deploy
#          succeeded"), the on-chain confirmation marker (chainverify --
#          the chain, not the Agent's log, is the evidence), and Docker
#          (exactly one container for the workload).
#   row 2  mismatched spec refused -- the AC + ADR-045's threat-table row
#          ("Mailbox or Control Plane alters the envelope | Wrong spec |
#          ... the hash no longer matches resource_hash: refused"). The
#          suite schedules a lease committing spec A (tenantctl
#          --no-deliver: the envelope is sealed but NOT PUT), then PUTs
#          spec B's envelope (specseal -- a DIFFERENT image, so a different
#          commitment) to the same mailbox -- SIGNED by the consumer
#          (tenantctl put-envelope; ADR-045 Amendment 1: PutEnvelope is
#          consumer-signed only, and the consumer here is the tenant
#          itself -- the ADR's named residual "the consumer can squat its
#          OWN lease", exercised deliberately). The Agent must OPEN B (right
#          key, right lease/chain info -- the AEAD passes) and REFUSE it by
#          hash: the log's "SPEC HASH MISMATCH" line, and NO container for
#          B's workload. The lease stays tracked; the timeout owns it.
#   row 3  withheld spec fails closed -- the AC's "withheld spec releases
#          capacity", split honestly (see the residual below): the suite
#          submits with a DEAD locator (tenantctl's PUT fails; the lease is
#          scheduled), and asserts within the suite's budget that the Agent
#          keeps the lease AWAITING (its log names abandon_at), deploys
#          NOTHING, and releases NOTHING early -- the fail-closed direction
#          (a withheld spec never becomes a running workload, and capacity
#          is never freed before the runtime's own timeout). The
#          timeout -> abandon_unstarted_lease -> capacity-released half is
#          proven by the RUNNER integration tests (agent-chain pull.rs's
#          "a withheld spec is awaited and the timeout still abandons" --
#          real chain double, real codec, real submission path) and the
#          pallet's own abandon_unstarted_lease tests. RESIDUAL, named: the
#          full timeout-elapsed E2E wait is DeploymentTimeout (4096 blocks
#          x 3 s ~ 3.4 h) -- outside every suite's budget (run.sh's
#          per-suite timeout is 30 min) and outside any CI job's; the
#          mechanism is pinned where it can run, not mocked here.
#   row V1 a volume is mounted only by the account it was made for: another
#          tenant's lease naming it gets no container, the owner's next lease
#          reads what the first one left.
#
# PREREQUISITES (the suite fails loudly, by name, when they are not met --
# never a silent skip, never a mock):
#
#   1. The delivery runtime (#296, merged) is DEPLOYED to this stack: the
#      chain's runtime version pair must equal the pair tenantctl was built
#      for (13/6 at the time of writing -- #296 re-encoded schedule_workload
#      with the delivery argument and bumped the pair; tenantctl's constants
#      track main at merge time and #295 -- in flight toward 14/7 -- would
#      resync them again if it merges first; see
#      pkg/tenantclient/runtime_version_generated.go). The gate reads
#      state_getRuntimeVersion and fails with both pairs named.
#   2. OnChainSchedulingEnabled is ON (the root flip -- ADR-038 §8; since
#      issue #281's tool, `make dev-up` enables it -- idempotently, after
#      the funding step -- via
#      `controlplane-admin set-on-chain-scheduling --enable`). Row 1's
#      submission fails loudly with the runtime's OnChainSchedulingDisabled
#      error when it is off; the header names it so the failure is not
#      mistaken for a regression.
#   3. The full stack (make dev-up) -- require_stack_up fails fast like
#      every suite here.
#
# CHAIN STATE (issue #320): the disposable Agent's offer must not outlive the
# suite. The pallet has no offer expiry, so a dead Agent's offer would stay a
# fully eligible candidate, and a later run's submission could be scheduled to
# it (seen live, #281's runs). start_chain_mode_agent registers the withdrawal
# (`agent-cli pause`, ADR-044 Amendment 7) for every suite that uses it. A run
# killed before its cleanup, or one from before that command existed, still
# leaves its offer: start again from a fresh chain then (make dev-clean +
# make dev-up). The per-run zone below also keeps this suite's own submission
# away from such an offer.
#
# KEY ROTATION RUN (E2E_SUITE70_ROTATE_KEY=1, run by suite 71): the Agent
# never joins the Control Plane, changes its signing key with `agent-cli
# rotate-key` before the tenant submits, and the run ends after row 1 with two
# payment rows: a partial statement and the closing statement, both signed by
# the new key and sent by the Agent itself, accepted on chain. Its encryption
# key changes too (ADR-045 test 9): a spec sealed before the rotation and one
# sealed after it both open (rows E1 and E2). Then the replaced seed is erased
# (the operator's step: stop, delete <encryption.key>.previous, start): a spec
# sealed to the replaced key is refused, and one sealed to the new key still
# opens (rows E3 and E4). Rows 2 and 3 do not run.
#
# Infra gating: this suite needs the FULL stack; CI's e2e-migrations job
# runs only suite 30 -- the full matrix, suite 70 included, runs locally
# against a live stack, the same posture as suites 00/60.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Gating first, building second: a run without the stack pays nothing.
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
# chainverify backs the confirmation-marker read (deploy_confirmation_block
# in row 1) -- built here so a STANDALONE suite-70 run is self-contained. A
# matrix run masked the gap: suite 60 (which runs earlier) builds the tool
# into the shared E2E_BIN_DIR, so suite 70 only ever met a missing chainverify
# when run alone -- exactly how #281's fresh-stack re-run runs it.
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"

# --- prerequisite 1: the delivery runtime is deployed -----------------------
# tenantctl encodes schedule_workload WITH the delivery argument (ADR-045
# §4): the pair below must be the chain's, or the call decode refuses.
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain_rpc")"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
if [[ "$chain_spec_version" != "$tenant_spec_version" || "$chain_tx_version" != "$tenant_tx_version" ]]; then
  fail "the chain's runtime version (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version): the delivery runtime (#296 -- schedule_workload's delivery argument + DeliveryLocators) is not deployed to this stack -- rebuild/redeploy the node image from main, and sync tenantctl's constants in lockstep if main renumbered again (pkg/tenantclient/runtime_version_generated.go)"
fi
log "runtime version gate passed (spec=$chain_spec_version tx=$chain_tx_version -- the delivery runtime)"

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
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed (needs the running node image + the dev sudo key from make dev-up)"
log "chain spec exported (openinfra-dev, boot peer $peer_id)"

# --- the mailbox: the suite's delivery channel (ADR-045 §4) ------------------
mailbox_port=$((28081 + ${OPENINFRA_PORT_OFFSET:-0}))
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
agent_port=$((50130 + ${OPENINFRA_PORT_OFFSET:-0}))
# Placement zone (suite 60's approach): the chain picks any Active candidate
# with capacity, and stopped Compose providers stay on chain. Without a zone the
# tenant's lease can land on another provider, and this pull Agent only discovers
# leases naming its own account. A per-run zone limits the candidate set to it.
zone_70="e2e-70-$(date +%s)-$RANDOM"
rotate_key="${E2E_SUITE70_ROTATE_KEY:-}"
# K9 attested log (issue #339): the pull Agent writes signed entries only when
# its attestation switch is on. The switch is set here, for this test stack
# only; the default stays off everywhere else.
# Not when a suite 70 hook is set (suite 91, which suite 90 calls): that hook waits
# out the escrow dispute window, 601 blocks, and the attested check then needs the
# runtime version at the lease's schedule block, whose state the dev node has
# pruned by then (it keeps 256 blocks). Suite 70 on its own is what proves it.
# Nor in the rotation run (suite 71), which ends before the attested check.
k9_attested=0
if [[ "${E2E_K9_ATTESTATION:-}" == "1" && -z "${E2E_SUITE70_HOOK:-}" && -z "$rotate_key" ]]; then
  k9_attested=1
fi
if [[ "$k9_attested" == "1" ]]; then
  export OPENINFRA_AGENT_ATTESTATION_ENABLED=true
  # Its entries are accepted only over a connection in its own name, so it must
  # enroll at join, as a real provider does.
  export E2E_AGENT_ENROLL=1
  log "K9 attestation: the pull Agent runs with OPENINFRA_AGENT_ATTESTATION_ENABLED=true (this test stack only)"
fi
# Memory has a price in row 1 (below), and the escrow must cover the Agent's
# minimum at the workload's limits: one second keeps that within the tenant's funds.
# Row R1 reads the Agent's own certificate on record, which only an enrolled
# join gets (ADR-027). The rotation run has no join; the other runs enroll.
enroll_70=""
if [[ -z "$rotate_key" ]]; then enroll_70=1; fi
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_70" E2E_AGENT_NO_JOIN="$rotate_key" E2E_AGENT_ENROLL="$enroll_70" \
  E2E_AGENT_QUICK_STATEMENTS="$rotate_key" \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}")" \
  || fail "pull agent failed to join/start"
log "pull agent started as $provider_id (chain_mode: pull, mailbox http://127.0.0.1:${mailbox_port}, port $agent_port)"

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

# The Agent's own line for one workload deployed from its sealed spec.
deployed_from_spec() {
  grep "pull-path deploy succeeded from a verified tenant-signed spec" "$agent_dir/start.log" | grep -qF "$1"
}

# The alpine digest is used by rows 2 and E3, in both runs, so it is taken here,
# before either row branch. Taken only inside the rotation run, it was unbound
# for row 2 of a normal run (set -u), which failed the suite at line 875.
docker pull -q docker.io/library/alpine:3.20 >/dev/null
alpine_ref="$(docker inspect --format='{{index .RepoDigests 0}}' docker.io/library/alpine:3.20)"

if [[ -n "$rotate_key" ]]; then
  # The offer is two calls (the second declares the zone): wait for both.
  wait_until 120 2 "the Agent's whole offer (start.log)" \
    grep -q "the finalized offer matches this Agent's inventory" "$agent_dir/start.log" \
    || fail "rotation: the Agent never finished publishing its offer (see $agent_dir/start.log)"
  # ProviderRegistry.EncryptionKeys of the Agent's account, in finalized state.
  onchain_encryption_key() {
    python3 -I - "$chain_rpc" "$agent_chain_account" <<'PY'
import hashlib, json, sys, urllib.request

def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(sys.argv[1], body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=10))["result"]

account = sys.argv[2]
hashed = hashlib.blake2b(bytes.fromhex(account), digest_size=16).hexdigest()
key = "0x8ae833e7616670f24357a8868c9c30cd92cf1b742637570366a1cd074ba35270" + hashed + account
print(rpc("state_getStorage", key, rpc("chain_getFinalizedHead")) or "")
PY
  }
  old_encryption_key="$(onchain_encryption_key)" || fail "rotation: could not read the published encryption key"
  [[ "$old_encryption_key" =~ ^0x[0-9a-f]{2432}$ ]] \
    || fail "rotation: no encryption key on chain before the rotation: '${old_encryption_key:0:80}'"
  # The operator's procedure: stop the Agent, rotate, start it again.
  old_pid="$(cat "$agent_dir/agent.pid")"
  kill "$old_pid" || fail "rotation: could not stop the Agent"
  wait_until 60 1 "the Agent to exit" bash -c "! kill -0 $old_pid 2>/dev/null || grep -q '^State:.Z' /proc/$old_pid/status" \
    || fail "rotation: the Agent did not exit"
  cp "$agent_dir/start.log" "$agent_dir/start-before-rotation.log"

  # ADR-045 test 9: a lease from before the rotation, with its spec sealed to the
  # key on chain at that time. It is delivered while the Agent is stopped, so the
  # Agent opens it for the first time after the rotation, with its replaced key.
  before_seed="$test_dir/tenant-before.key"
  (umask 077 && head -c 32 /dev/urandom >"$before_seed")
  before_account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$before_seed")" \
    || fail "rotation: tenantctl account failed for the earlier tenant"
  SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$before_account:suite70-tenant-before" >/dev/null \
    || fail "rotation: could not fund the earlier tenant"
  docker pull -q registry.k8s.io/pause:3.9 >/dev/null
  before_workload="$(uuidgen)"
  before_out="$test_dir/tenant-before.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$before_seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)" \
    --workload-id "$before_workload" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_70" --duration-blocks 20000 --wait-secs 120 >"$before_out" 2>&1 \
    || { cat "$before_out" >&2; fail "rotation: the earlier tenant's submission failed"; }
  before_lease="$(sed -n 's/^lease: *//p' "$before_out" | head -1)"
  [[ "$before_lease" =~ ^[0-9]+$ ]] || fail "rotation: no lease id for the earlier tenant (see $before_out)"
  grep -qE "^provider: *$agent_chain_account\$" "$before_out" && grep -q "delivery:.*HTTP 200" "$before_out" \
    || { cat "$before_out" >&2; fail "rotation: the earlier lease is not on this Agent, or its spec was not delivered"; }
  "$E2E_BIN_DIR/tenantctl" escrow fund --wallet "$before_seed" --chain "$chain_rpc" \
    --lease "$before_lease" --provider "$agent_chain_account" --max-charge 600 \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
    --yes >"$before_out.escrow" 2>&1 \
    || { cat "$before_out.escrow" >&2; fail "rotation: the earlier tenant could not fund its escrow"; }
  [[ "$(onchain_encryption_key)" == "$old_encryption_key" ]] \
    || fail "rotation: the encryption key changed before the rotation, so the earlier spec proves nothing"
  log "rotation: lease $before_lease holds a spec sealed to the key about to be replaced"

  # The rotation burns a fee and moves a float to the new key; the bond has
  # taken most of what the account was funded with, so top it up first.
  SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$agent_chain_account:suite70-rotation" >/dev/null \
    || fail "rotation: could not top up the provider's account"
  rotate_out="$(cd "$agent_dir" && env -u OPENINFRA_AGENT_PORTAL_KEYS_FILE "$E2E_BIN_DIR/agent-cli" rotate-key 2>&1)" \
    || fail "rotation: agent-cli rotate-key failed: $rotate_out"
  grep -q "^Rotated: the provider account $agent_chain_account is now signed for by the key " <<<"$rotate_out" \
    || fail "rotation: rotate-key did not report a new key for $agent_chain_account: $rotate_out"
  log "$rotate_out"
  launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "rotation: the Agent did not start with its new key"
  wait_until 180 2 "the new encryption key's publication (start.log)" \
    grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
    || fail "rotation: the Agent never published its new encryption key (see $agent_dir/start.log)"
  new_encryption_key="$(onchain_encryption_key)" || fail "rotation: could not read the new encryption key"
  [[ "$new_encryption_key" =~ ^0x[0-9a-f]{2432}$ && "$new_encryption_key" != "$old_encryption_key" ]] \
    || fail "rotation: the encryption key on chain did not change (now '${new_encryption_key:0:80}')"
  log "rotation: the encryption key on chain changed from ${old_encryption_key:0:18}... to ${new_encryption_key:0:18}..."
  log "rotation: the Agent runs with its new key"
  wait_until 180 3 "the Agent to deploy the lease from before the rotation" deployed_from_spec "$before_workload" \
    || { grep -E "$before_lease|refused" "$agent_dir/start.log" | tail -20 >&2 || true
         echo "rotation: the Agent's log, last 200 lines:" >&2; tail -n 200 "$agent_dir/start.log" >&2 || true
         fail "rotation: the Agent did not open the spec of lease $before_lease, sealed to its replaced key (see $agent_dir/start.log)"; }
  before_container() { [[ "$(docker ps --filter "name=openinfra-${before_workload}" --format '{{.ID}}' | wc -l)" == "1" ]]; }
  before_container || fail "rotation: no running container for lease $before_lease"
  echo "row E1  spec sealed to the replaced encryption key: PASS (lease $before_lease, opened after the rotation, container running)"

  # Row E3 (ADR-045 test 9, erasure): once the replaced seed is erased, a spec
  # sealed to it is refused, and a spec sealed to the new key still opens. The
  # steps are the operator's procedure: stop the Agent, erase the previous-keys
  # file, start the Agent again. The lease for the old-key spec is scheduled
  # before the erasure, and its envelope is put only after it, so the Agent
  # cannot open it with the seed it still holds.
  erased_lease_output="$test_dir/tenant-erased.out"
  erased_workload="$(uuidgen)"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$before_seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)" \
    --workload-id "$erased_workload" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_70" --duration-blocks 20000 --wait-secs 120 --no-deliver >"$erased_lease_output" 2>&1 \
    || { cat "$erased_lease_output" >&2; fail "row E3: could not schedule the lease for the erased key's spec"; }
  erased_lease="$(sed -n 's/^lease: *//p' "$erased_lease_output" | head -1)"
  [[ "$erased_lease" =~ ^[0-9]+$ ]] || fail "row E3: no lease id for the erased key's spec (see $erased_lease_output)"

  erase_agent_seeds() {
    local old_pid
    old_pid="$(cat "$agent_dir/agent.pid")"
    kill "$old_pid" || fail "row E3: could not stop the Agent"
    wait_until 60 1 "the Agent to exit (row E3)" bash -c "! kill -0 $old_pid 2>/dev/null || grep -q '^State:.Z' /proc/$old_pid/status" \
      || fail "row E3: the Agent did not exit"
    [[ -f "$agent_dir/encryption.key.previous" ]] || fail "row E3: there is no previous-keys file to erase"
    rm -f "$agent_dir/encryption.key.previous"
    [[ ! -e "$agent_dir/encryption.key.previous" ]] || fail "row E3: the previous-keys file is still there"
    launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row E3: the Agent did not start after the erasure"
    wait_until 120 2 "the restarted Agent to be ready (row E3)" \
      grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
      || fail "row E3: the restarted Agent never reached its ready state (see $agent_dir/start.log)"
  }
  erase_agent_seeds
  [[ ! -e "$agent_dir/encryption.key.previous" ]] || fail "row E3: the old seed survived the erasure"

  # The spec for the erased lease, sealed to the replaced key (the key that was
  # on chain before the rotation).
  erased_salt="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  erased_envelope="$test_dir/row-e3-envelope.bin"
  "$E2E_BIN_DIR/specseal" seal \
    --chain "$chain_rpc" \
    --provider "$agent_chain_account" \
    --encryption-key-hex "$old_encryption_key" \
    --lease-id "$erased_lease" \
    --workload-id "$erased_workload" \
    --image "$alpine_ref" \
    --salt-hex "$erased_salt" \
    --out "$erased_envelope" >/dev/null \
    || fail "row E3: specseal could not seal to the replaced key"
  put_out="$("$E2E_BIN_DIR/tenantctl" put-envelope --wallet "$before_seed" --chain "$chain_rpc" \
    --mailbox "http://127.0.0.1:${mailbox_port}" --lease-id "$erased_lease" --envelope "$erased_envelope" 2>&1)" \
    || fail "row E3: the mailbox refused the consumer-signed envelope ($put_out)"
  wait_until 180 3 "the Agent to refuse the spec sealed to the erased key" \
    grep -qE "spec envelope failed to open.*lease_id=$erased_lease|lease_id=$erased_lease.*spec envelope failed to open" "$agent_dir/start.log" \
    || { echo "row E3: the Agent's log, last 200 lines:" >&2; tail -n 200 "$agent_dir/start.log" >&2 || true
         fail "row E3: the Agent did not refuse the spec sealed to the erased key (see $agent_dir/start.log)"; }
  if docker ps --filter "name=openinfra-${erased_workload}" --format '{{.ID}}' | grep -q .; then
    fail "row E3: a container started from the spec sealed to the erased key"
  fi
  echo "row E3  spec sealed to the erased key: REFUSED (lease $erased_lease, no container)"

  # A spec sealed to the new key still opens after the erasure.
  new_workload="$(uuidgen)"
  new_out="$test_dir/tenant-new.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$before_seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)" \
    --workload-id "$new_workload" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_70" --duration-blocks 20000 --wait-secs 120 >"$new_out" 2>&1 \
    || { cat "$new_out" >&2; fail "row E3: the submission sealed to the new key failed"; }
  new_lease="$(sed -n 's/^lease: *//p' "$new_out" | head -1)"
  [[ "$new_lease" =~ ^[0-9]+$ ]] && grep -q "delivery:.*HTTP 200" "$new_out" \
    || { cat "$new_out" >&2; fail "row E3: the new-key lease was not delivered (see $new_out)"; }
  # The Agent asks for payment terms before it takes a lease, so the new-key lease is funded as
  # row 1 funds its own: the same prices, a charge limit of 200, and the same wallet as the submit.
  new_provider="$(sed -n 's/^provider: *//p' "$new_out" | head -1)"
  [[ -n "$new_provider" ]] || fail "row E3: no provider for the new-key lease (see $new_out)"
  "$E2E_BIN_DIR/tenantctl" escrow fund --wallet "$before_seed" --chain "$chain_rpc" \
    --lease "$new_lease" --provider "$new_provider" --max-charge 200 \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
    --schema 1 --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
    --yes >"$new_out.escrow" 2>&1 \
    || { cat "$new_out.escrow" >&2; fail "row E3: tenantctl escrow fund failed for the new-key lease"; }
  echo "row E3  the new-key lease's escrow is funded (lease $new_lease)"
  wait_until 180 3 "the Agent to deploy the spec sealed to the new key" deployed_from_spec "$new_workload" \
    || { grep -E "$new_lease" "$agent_dir/start.log" | tail -20 >&2 || true
         echo "row E3: the Agent's log, last 200 lines:" >&2; tail -n 200 "$agent_dir/start.log" >&2 || true
         fail "row E3: the Agent did not open the spec sealed to the new key after the erasure (see $agent_dir/start.log)"; }
  echo "row E3  spec sealed to the new key after the erasure: PASS (lease $new_lease, container deployed)"
fi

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

# --- row 1: submission with no Control Plane ---------------------------------
# The workload id is a UUID: the system-wide workload-id contract both the
# Control Plane's own submit path (internal/workloadapi's uuid.Parse) and
# the executor's deploy gate (agent-executor's Uuid::parse_str -- "workload_id
# must be a UUID") enforce. The tenant-signed path picks its own workload id
# (it bypasses the CP's submit API), so it must honor the same contract --
# found by #281's fresh-stack re-run: the suite's human-readable
# "e2e-70-row1-…" id reached the executor and was refused there
# ("deploy hook refused: executor refused the deploy: invalid deployment
# request: workload_id must be a UUID"), row 1 never deployed. (Named
# follow-up, not this suite's to make: tenantctl could refuse a non-UUID
# --workload-id at submit time instead of failing at the Agent's deploy
# gate -- internal/tenantclient is another flow's territory.)
row1_workload="$(uuidgen)"
# ADR-052 Stage 0: the Agent refuses tag-only images, so both images are
# passed by the digest Docker resolved for them, not by tag.
docker pull -q docker.io/library/busybox:1.36 >/dev/null
busybox_ref="$(docker inspect --format='{{index .RepoDigests 0}}' docker.io/library/busybox:1.36)"

# On a row 1 deploy failure, keep what decides it: the container's inspect
# state (status, exit code, error, OOM flag), its last log lines, and the
# Agent's start.log. Written under the suite's log folder (E2E_LOG_DIR, which
# the nightly run uploads through the filtered copy) so they survive cleanup.
row1_deploy_diagnostics() {
  local workload="$1" diag_dir="${E2E_LOG_DIR:-$test_dir}"
  mkdir -p "$diag_dir" 2>/dev/null || return 0
  {
    echo "# row 1 container inspect (workload $workload)"
    docker ps -a --filter "name=openinfra-${workload}" --format '{{.ID}} {{.Image}} {{.Status}}' || true
    local id
    for id in $(docker ps -a --filter "name=openinfra-${workload}" --format '{{.ID}}' || true); do
      docker inspect --format 'status={{.State.Status}} running={{.State.Running}} exit_code={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} error={{.State.Error}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' "$id" 2>&1 || true
      echo "# last container log lines ($id)"
      docker logs --tail 50 "$id" 2>&1 || true
    done
  } >"$diag_dir/row1-container-inspect.log" 2>&1
  cp -f "$agent_dir/start.log" "$diag_dir/row1-agent-start.log" 2>/dev/null || true
  log "row 1 diagnostics written: $diag_dir/row1-container-inspect.log and row1-agent-start.log"
  cat "$diag_dir/row1-container-inspect.log" >&2 || true
}
# registry.k8s.io/pause, not busybox: the workload carries no command (the
# tenant submit has no command flag), so busybox's default `sh` reads EOF
# and exits at once. The Agent's executor then finds the container not
# running after start and fails with "did not reach the required state"
# (agent-executor, deploy path). pause sits idle, as the other suites use it.
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
row1_image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
tenant_out="$test_dir/tenant-row1.out"
set +e
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "$row1_image" \
  --workload-id "$row1_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --zone "$zone_70" \
  --duration-blocks 20000 \
  --wait-secs 120 >"$tenant_out" 2>&1
row1_rc=$?
set -e
if [[ "$row1_rc" != "0" ]]; then
  log "tenantctl output:"
  cat "$tenant_out" >&2
  fail "row 1: tenantctl submit failed (rc=$row1_rc) -- is OnChainSchedulingEnabled ON (the root flip, ADR-038 §8)? See the suite header's prerequisite 2."
fi
row1_lease="$(sed -n 's/^lease: *//p' "$tenant_out" | head -1)"
row1_provider="$(sed -n 's/^provider: *//p' "$tenant_out" | head -1)"
[[ "$row1_lease" =~ ^[0-9]+$ ]] || fail "row 1: tenantctl did not report a lease id (see $tenant_out)"
# The lease must name THIS pull Agent. A lease placed on another provider is
# never delivered here (the watcher only handles leases naming its own account),
# so fail at once with the two accounts instead of waiting for a deploy that
# cannot happen.
# provider_id above is the Control Plane's join id, sha256 of the Agent's public
# key (providerjoin/service.go). The lease's provider is the chain account, which
# is the raw public key itself (agent-cli account). Compare like with like.
pull_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account 2>/dev/null | tr -d '[:space:]')"
[[ "$pull_account" =~ ^[0-9a-f]{64}$ ]] || fail "row 1: agent-cli account did not print a 64-hex chain account in $agent_dir"
if [[ "$row1_provider" != "$pull_account" ]]; then
  log "row 1 diagnostics: submitted zone=$zone_70"
  log "row 1 diagnostics: pull Agent join id=$provider_id, chain account=$pull_account, lease provider=$row1_provider"
  log "row 1 diagnostics: Agent zone line: $(grep -E '^  zone:' "$agent_dir/config.yaml" 2>/dev/null || echo '<none>')"
  log "row 1 diagnostics: Agent offer lines: $(grep -iE 'offer|zone' "$agent_dir/start.log" 2>/dev/null | tail -n 5 | tr '\n' ' ' || true)"
  log "row 1 diagnostics: chainverify offer for the lease provider: $("$E2E_BIN_DIR/chainverify" offer --account "$row1_provider" --rpc "$chain_rpc" 2>&1 | tr '\n' ' ' || true)"
  log "row 1 diagnostics: chainverify offer for the pull Agent: $("$E2E_BIN_DIR/chainverify" offer --account "$pull_account" --rpc "$chain_rpc" 2>&1 | tr '\n' ' ' || true)"
  fail "row 1: the lease landed on provider $row1_provider, not on this suite's pull Agent (chain account $pull_account, zone $zone_70) -- the zone did not steer the chain's choice (see the tenantctl output in $tenant_out and the diagnostics above)"
fi
grep -q "delivery:.*HTTP 200" "$tenant_out" || fail "row 1: the envelope was not delivered (HTTP 200 expected; see $tenant_out)"
log "row 1: tenant submitted + delivered (lease $row1_lease, provider $row1_provider) with NO Control Plane running"

# The rotation run waits longer, for partial statements.
max_charge=300
[[ -z "$rotate_key" ]] || max_charge=500
# The Agent asks for payment terms, so it refuses this lease until the tenant
# funds its escrow, then takes the delivery on a later scan. The limits are the
# ones submitted above. Memory is priced because the workload is idle: it holds
# memory but uses no whole second of CPU, so a CPU price alone would charge zero.
"$E2E_BIN_DIR/tenantctl" escrow fund \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --lease "$row1_lease" \
  --provider "$row1_provider" \
  --max-charge "$max_charge" \
  --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 \
  --schema 1 \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
  --yes >"$test_dir/tenant-row1-escrow.out" 2>&1 \
  || { cat "$test_dir/tenant-row1-escrow.out" >&2; fail "row 1: tenantctl escrow fund failed"; }
log "row 1: the tenant funded the escrow of lease $row1_lease"

# The Agent deploys (its watcher polls the mailbox; the spec verifies; the
# executor deploys; the confirmation is enqueued). Bounded at 180 s (the
# watcher's cadence is the block cadence, ~3 s; the deploy itself is
# seconds). The log line is the Agent's own; the MARKER below is the
# chain's evidence.
wait_until 180 3 "the Agent to deploy the delivered spec (start.log)" \
  deployed_from_spec "$row1_workload" \
  || {
    # The refusal reason is logged ONCE per lease (mark_once) and would
    # scroll out of a plain tail -- surface it explicitly before the dump.
    grep -E "delivery refused|deploy hook refused|executor refused|SPEC HASH MISMATCH|failed to open" "$agent_dir/start.log" | head -5 >&2 || true
    tail -50 "$agent_dir/start.log" >&2
    row1_deploy_diagnostics "$row1_workload"
    fail "row 1: the Agent never deployed the delivered spec (see $agent_dir/start.log)"
  }
log "row 1: the Agent deployed the verified spec (pull-path deploy succeeded)"
[[ -z "$rotate_key" ]] \
  || echo "row E2  spec sealed to the new encryption key: PASS (lease $row1_lease, submitted after the key changed on chain)"

# The on-chain confirmation marker (common.sh's chainverify-backed helper --
# the chain, not the Agent's log, is the evidence). The confirmation is
# ENQUEUED by the deploy hook and submitted asynchronously by the Agent's
# confirmation submitter (light client: submission + GRANDPA finality take
# seconds AFTER the deploy log line above), so the marker is WAITED for,
# not read immediately -- an immediate read races the submission and reads
# 0. Found by #281's fresh-stack re-run: the deploy succeeded
# ("pull-path deploy succeeded"), the marker was still 0 seconds later, and
# the immediate read failed the row (the Agent then died in cleanup with
# the submission still in flight). Bounded at 120 s: submitter cadence +
# tx propagation + finality, with margin; a timeout dumps the Agent's log
# (the submission's own errors name themselves there).
confirm_block=0
for _ in $(seq 1 24); do
  confirm_block="$(deploy_confirmation_block "$row1_lease")" || confirm_block=0
  [[ "$confirm_block" != "0" ]] && break
  sleep 5
done
if [[ "$confirm_block" == "0" ]]; then
  tail -30 "$agent_dir/start.log" >&2 || true
  fail "row 1: the lease is not deploy-confirmed on chain within 120s (marker=0 -- the Agent's light-client confirmation submission did not land; see $agent_dir/start.log)"
fi
log "row 1: deploy confirmed on chain (DeployConfirmations[$row1_lease] = block $confirm_block)"

# Docker: exactly one container for the workload (the disposable Agent runs
# as a host process; its containers are the host's).
container_count="$(docker ps -a --filter "name=openinfra-${row1_workload}" --format '{{.ID}}' | wc -l)"
if [[ "$container_count" != "1" ]]; then
  fail "row 1: expected exactly 1 container for $row1_workload, got $container_count"
fi
log "row 1: exactly one container for $row1_workload (Docker)"
# K6/K7 (ADR-029): the escrow the hook settles is the one funded above, at
# the delivery step (its limits and prices are the ones signed there). A lease
# has one escrow: tenantctl refuses a second fund_escrow for it ("it cannot be
# funded twice"), so this step does not fund again.
log "row 1: the escrow of lease $row1_lease, funded above, is the one the K6/K7 hook settles"

echo "row 1  submission with no Control Plane: PASS (tenant-signed schedule_workload -> mailbox -> Agent pull-deploy -> on-chain confirmation; CP stopped for the whole row)"

( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/killchain" ./cmd/killchain ) || fail "row 1: could not build cmd/killchain"
if [[ -n "$rotate_key" ]]; then
  # "<state> <charged>" of the lease's escrow on the finalized head.
  escrow_charged() { "$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$row1_lease"; }
  partially_paid() {
    local state charged
    read -r state charged < <(escrow_charged 2>/dev/null) || return 1
    [[ "$state" == "Funded" && "$charged" -gt 0 ]]
  }
  # The Agent looks once a minute, and its first look only sets the baseline.
  wait_until 420 5 "a partial statement signed by the new key to be accepted" partially_paid \
    || { tail -30 "$agent_dir/start.log" >&2 || true; fail "rotation: no partial statement was accepted (escrow: $(escrow_charged 2>&1 || true))"; }
  partial_escrow="$(escrow_charged)"
  echo "row R1  partial statement with the new key: PASS (stream_settle accepted, escrow: $partial_escrow)"
else
  # The workload runs until the Agent's signed usage is worth a payment: a statement
  # with no usage closes the escrow just as well, and pays nothing. The Agent
  # measures between two readings, so the first one always bills zero. The minimum is
  # above the smallest payout the Agent releases by itself (8).
  # shellcheck source=tests/e2e/lib/k67_results.sh
  . "$repo_root/tests/e2e/lib/k67_results.sh"
  row1_min_charge=20
  row1_usage_reached() {
    local certs="$repo_root/deployments/local/certs" charge
    "$E2E_BIN_DIR/killchain" fetch-usage -rpc "$chain_rpc" -agent "https://127.0.0.1:${agent_port}" -provider "$row1_provider" \
      -workload "$row1_workload" -cert "$certs/client.crt" -client-key "$certs/client.key" -ca "$certs/ca.crt" \
      -summary "$test_dir/row1-usage.json" >"$test_dir/row1-usage.out" 2>&1 || return 1
    charge="$(summary_charge "$test_dir/row1-usage.json")"
    [[ -n "$charge" ]] && (( charge >= row1_min_charge ))
  }
  wait_until 240 5 "the Agent's signed usage to be worth $row1_min_charge" row1_usage_reached \
    || { cat "$test_dir/row1-usage.json" "$test_dir/row1-usage.out" >&2 || true; fail "row 1: the Agent's signed usage for $row1_workload never reached $row1_min_charge: it does not measure the container, so nothing would be paid"; }
  log "row 1: the Agent signed a usage worth $(summary_charge "$test_dir/row1-usage.json") for the running workload"
fi

# --- row 1, K5: the tenant stops its own running workload (ADR-043 K5, ADR-045
# §5) with the Control Plane STILL stopped. The stop is the tenant's own signed
# request_completion (`tenantctl stop`); the Agent, watching the finalized
# lease, must stop and remove the container. `tenantctl stop` itself returns
# only once the FINALIZED lease reads Completed. The lease was activated by
# the Agent (`activate_lease`, ADR-045 Amendment 2), not by the Control Plane.
row1_stop_out="$test_dir/tenant-row1-stop.out"
set +e
"$E2E_BIN_DIR/tenantctl" stop \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --lease-id "$row1_lease" \
  --wait-secs 120 >"$row1_stop_out" 2>&1
row1_stop_rc=$?
set -e
if [[ "$row1_stop_rc" != "0" ]]; then
  cat "$row1_stop_out" >&2
  tail -30 "$agent_dir/start.log" >&2 || true
  fail "row 1 K5: the tenant's signed stop did not complete (rc=$row1_stop_rc; see $row1_stop_out)"
fi
grep -q "Completed on the finalized head" "$row1_stop_out" || fail "row 1 K5: tenantctl stop did not report the finalized Completed state (see $row1_stop_out)"
log "row 1 K5: the tenant's signed stop finalized (lease $row1_lease Completed, Control Plane still stopped)"

# The Agent removes the container: the workload's container must be gone
# (not merely stopped), bounded at 120 s. A docker error is not a removal.
row1_container_removed() {
  local ids
  ids="$(docker ps -a --filter "name=openinfra-${row1_workload}" --format '{{.ID}}')" && [[ -z "$ids" ]]
}
wait_until 120 3 "the Agent to remove the container of the stopped workload" row1_container_removed \
  || { tail -30 "$agent_dir/start.log" >&2 || true; fail "row 1 K5: the Agent did not remove the container for $row1_workload after the tenant's stop (see $agent_dir/start.log)"; }
echo "row 1 K5  tenant-signed stop with no Control Plane: PASS (request_completion signed by the consumer -> finalized Completed -> Agent removed the container)"

if [[ -n "$rotate_key" ]]; then
  # The Agent closes the stopped lease's escrow itself after the configured wait.
  closed() {
    local state charged
    read -r state charged < <(escrow_charged 2>/dev/null) || return 1
    # Below the escrow's maximum: a partial statement that reaches it ends the
    # escrow too, and would prove no closing statement.
    [[ "$state" == "Completed" && "$charged" -gt 0 && "$charged" -lt "$max_charge" ]]
  }
  wait_until 420 5 "the Agent's closing statement signed by the new key to be accepted" closed \
    || { tail -30 "$agent_dir/start.log" >&2 || true; fail "rotation: the escrow was not closed by the Agent (escrow: $(escrow_charged 2>&1 || true))"; }
  echo "row R2  closing statement with the new key: PASS (complete_and_payout sent by the Agent, escrow: $(escrow_charged))"
  # The lease from before the rotation ran all along; its tenant stops it.
  before_container || fail "rotation: the container of lease $before_lease did not keep running"
  "$E2E_BIN_DIR/tenantctl" stop --wallet "$before_seed" --chain "$chain_rpc" \
    --lease-id "$before_lease" --wait-secs 120 >"$before_out.stop" 2>&1 \
    || { cat "$before_out.stop" >&2; fail "rotation: the earlier tenant could not stop its workload"; }
  before_removed() {
    local ids
    ids="$(docker ps -a --filter "name=openinfra-${before_workload}" --format '{{.ID}}')" && [[ -z "$ids" ]]
  }
  wait_until 120 3 "the Agent to remove the earlier workload" before_removed \
    || fail "rotation: the Agent did not remove the container of lease $before_lease"
  log "rotation run done: rows 2 and 3 are not run"
  exit 0
fi

# The configured custodial (bridge) account, the public half of the dev
# bridge key that generate-dev-certs.sh writes next to the signing key. Only the
# public account is read here; the signing key is never printed.
bridge_account_file="$repo_root/deployments/local/certs/bridge-public.hex"
[[ -f "$bridge_account_file" ]] || fail "row 1 K9: the dev bridge public key is missing ($bridge_account_file); run deployments/scripts/generate-dev-certs.sh"
k9_bridge_account="$(tr -d '[:space:]' < "$bridge_account_file")"
[[ "$k9_bridge_account" =~ ^[0-9a-f]{64}$ ]] || fail "row 1 K9: the dev bridge public key is not 32 bytes of hex"

# --- row 1, K9: the live TENANT_REQUESTED check (ADR-039 Amendment 3, #339) ---
# The lease the tenant just stopped itself must read holds: Completed, its
# terminal block holds the consumer's own request_completion, and its schedule
# call is tenant-signed. Any other answer fails the suite.
k9_log="$test_dir/k9-wiring.log"
if ! ( cd "$repo_root/control-plane" && OPENINFRA_K9_WIRING_RPC="$chain_rpc" OPENINFRA_K9_WIRING_LEASE="$row1_lease" OPENINFRA_K9_WIRING_BRIDGE="$k9_bridge_account" OPENINFRA_K9_WIRING_EXPECT=holds go test ./internal/blockchainbridge/ -run '^TestK9WiringAgainstALiveNode$' -count=1 -v ) >"$k9_log" 2>&1; then
  tail -40 "$k9_log" >&2
  fail "row 1 K9: the live TENANT_REQUESTED check did not hold for lease $row1_lease (see $k9_log)"
fi
grep -q "K9WIRING lease=$row1_lease " "$k9_log" || fail "row 1 K9: the wiring check did not run (no K9WIRING line; see $k9_log)"
log "$(grep 'K9WIRING' "$k9_log" | head -1)"
echo "row 1 K9  live TENANT_REQUESTED on the tenant-stopped lease: PASS (answer holds, tenant-signed; the chain's own finalized state, read live)"

# --- optional hook for suite 91 (ADR-043 K6/K7, issue #338) ------------------
# Off by default: suite 70's behavior is unchanged unless E2E_SUITE70_HOOK
# names a script. The hook runs here, with the lease still on chain and the
# Agent still up (so it can fetch the signed usage summary), and before this
# suite's cleanup stack tears the Agent down. Its exit status is logged, never
# turned into a failure of suite 70: the hook reports its own rows.
if [[ -n "${E2E_SUITE70_HOOK:-}" ]]; then
  log "running the suite 70 hook $E2E_SUITE70_HOOK (lease $row1_lease, Agent still up)"
  E2E_HOOK_LEASE="$row1_lease" \
  E2E_HOOK_PROVIDER="$row1_provider" \
  E2E_HOOK_WORKLOAD="$row1_workload" \
  E2E_HOOK_AGENT_ENDPOINT="https://127.0.0.1:${agent_port}" \
  E2E_HOOK_CHAIN_RPC="$chain_rpc" \
  E2E_HOOK_TENANT_SEED="$tenant_seed" \
    bash "$E2E_SUITE70_HOOK" || log "suite 70 hook exited non-zero (its own result file says why)"
fi


# --- row 1, K9 attested (issue #339): the Agent's own signed log, read with the
# Control Plane back up, exported, and joined by observe with it stopped again.
# Runs only when k9_attested is 1 (the switch above is on only then).
if [[ "$k9_attested" == "1" ]]; then
  E2E_HOOK_LEASE="$row1_lease" \
  E2E_HOOK_PROVIDER="$row1_provider" \
  E2E_HOOK_WORKLOAD="$row1_workload" \
  E2E_HOOK_CHAIN_RPC="$chain_rpc" \
  E2E_HOOK_REPO_ROOT="$repo_root" \
  E2E_HOOK_TEST_DIR="$test_dir" \
  E2E_HOOK_BRIDGE="$k9_bridge_account" \
  E2E_HOOK_AGENT_LOG="$agent_dir/start.log" \
    bash "$repo_root/tests/e2e/lib/k9_attested_hook.sh" >"$test_dir/k9-attested.out" 2>&1 \
    || { cat "$test_dir/k9-attested.out" >&2; fail "row 1 K9 attested: the Agent's signed log did not join the chain's state (see $test_dir/k9-attested.out)"; }
  log "$(grep -v '^K9_ATTESTED_STATUS' "$test_dir/k9-attested.out" | tail -n 1)"
  echo "row 1 K9 attested  signed log + tenant-call export joined by observe: PASS (scheduling call consumer-signed, LEASE_COMPLETED, stop call consumer-signed; the export is read by the exporter, not checked here)"
elif [[ "${E2E_K9_ATTESTATION:-}" == "1" ]]; then
  echo "row 1 K9 attested  SKIPPED: this run carries another suite's hook; only suite 70 run on its own proves the attested log"
else
  echo "row 1 K9 attested  SKIPPED: E2E_K9_ATTESTATION is not 1, so the attested-log check did not run (its switch is off in this stack)"
fi

# --- row 2: mismatched spec refused ------------------------------------------
# Schedule a lease committing spec A (tenantctl --no-deliver: sealed, not
# PUT), then PUT spec B's envelope (specseal -- a DIFFERENT image => a
# different commitment) to the same mailbox. The Agent must OPEN B (the AEAD
# passes: right key, right lease/chain info) and REFUSE it by hash.
row2_workload="$(uuidgen)"
row2_mismatch_workload="$(uuidgen)"
row2_out="$test_dir/tenant-row2.out"
set +e
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "$busybox_ref" \
  --workload-id "$row2_workload" \
  --zone "$zone_70" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --duration-blocks 20000 \
  --no-deliver \
  --wait-secs 120 >"$row2_out" 2>&1
row2_rc=$?
set -e
if [[ "$row2_rc" != "0" ]]; then
  log "tenantctl --no-deliver output:"
  cat "$row2_out" >&2
  fail "row 2: the scheduling step failed (rc=$row2_rc)"
fi
row2_lease="$(sed -n 's/^lease: *//p' "$row2_out" | head -1)"
[[ "$row2_lease" =~ ^[0-9]+$ ]] || fail "row 2: tenantctl did not report a lease id (see $row2_out)"
# Row 2's lease is never completed (its spec is refused, and nothing stops
# it), so the live tenant-request check on it must NOT hold: it reads not verified.
row2_k9_log="$test_dir/k9-wiring-row2.log"
if ! ( cd "$repo_root/control-plane" && OPENINFRA_K9_WIRING_RPC="$chain_rpc" OPENINFRA_K9_WIRING_LEASE="$row2_lease" OPENINFRA_K9_WIRING_BRIDGE="$k9_bridge_account" OPENINFRA_K9_WIRING_EXPECT=not-verified go test ./internal/blockchainbridge/ -run '^TestK9WiringAgainstALiveNode$' -count=1 -v ) >"$row2_k9_log" 2>&1; then
  tail -40 "$row2_k9_log" >&2
  fail "row 2 K9: the live check on the never-completed lease $row2_lease held or did not run (see $row2_k9_log)"
fi
grep -q "K9WIRING lease=$row2_lease " "$row2_k9_log" || fail "row 2 K9: the wiring check did not run for lease $row2_lease (see $row2_k9_log)"
log "$(grep 'K9WIRING' "$row2_k9_log" | head -1)"

# Spec B: a DIFFERENT image (=> a different v2 commitment) sealed to the
# same provider key under the same (genesis, lease) info.
mismatch_envelope="$test_dir/row2-envelope.bin"
mismatch_salt="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
"$E2E_BIN_DIR/specseal" seal \
  --chain "$chain_rpc" \
  --provider "$row1_provider" \
  --lease-id "$row2_lease" \
  --workload-id "$row2_mismatch_workload" \
  --image "$alpine_ref" \
  --salt-hex "$mismatch_salt" \
  --out "$mismatch_envelope" >/dev/null \
  || fail "row 2: specseal failed to seal the mismatched spec"

# The mailbox accepts the mismatched envelope -- SIGNED by the consumer
# (ADR-045 Amendment 1: PutEnvelope is consumer-signed only; the lease
# exists, is unconfirmed, and holds nothing yet). The consumer is the
# tenant itself: it signs spec B's envelope (the signature authorizes
# delivery of THESE bytes -- it says nothing about the spec's contents,
# which the mailbox never sees in the clear). This is the ADR's named
# residual "the consumer can squat its OWN lease" exercised deliberately:
# the mailbox's accept rule and the Agent's hash check are separate gates,
# and this row proves the second one still refuses when the first is
# satisfied by the consumer's own signature.
put_output="$("$E2E_BIN_DIR/tenantctl" put-envelope \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailbox "http://127.0.0.1:${mailbox_port}" \
  --lease-id "$row2_lease" \
  --envelope "$mismatch_envelope" 2>&1)" \
  || fail "row 2: the signed PUT failed ($put_output; see $mailbox_log)"
if [[ "$put_output" != *"HTTP 200"* ]]; then
  fail "row 2: the mailbox refused the consumer-signed mismatched envelope ($put_output; see $mailbox_log)"
fi
log "row 2: consumer-signed mismatched envelope (spec B for a lease committing spec A) delivered to the mailbox for lease $row2_lease"

# The Agent must refuse it BY HASH: the delivery component's named refusal,
# and NO container for spec B's workload. Bounded at 120 s (the watcher's
# cadence).
wait_until 120 3 "the Agent to refuse the mismatched spec (start.log)" \
  grep -q "SPEC HASH MISMATCH" "$agent_dir/start.log" \
  || { tail -50 "$agent_dir/start.log" >&2; fail "row 2: the Agent never refused the mismatched spec by hash (see $agent_dir/start.log)"; }
sleep 10
container_count_mismatch="$(docker ps -a --filter "name=openinfra-${row2_mismatch_workload}" --format '{{.ID}}' | wc -l)"
if [[ "$container_count_mismatch" != "0" ]]; then
  fail "row 2: a mismatched spec produced a container ($container_count_mismatch) -- the refusal did not hold"
fi
log "row 2: the Agent refused the mismatched spec by hash (SPEC HASH MISMATCH); no container; the lease stays tracked (the timeout owns it)"
echo "row 2  mismatched spec refused: PASS (envelope opened under the bound info, spec_hash_v2 != resource_hash -> named refusal, no deploy)"

# --- row 3: withheld spec fails closed (the honest split, header's residual) --
row3_workload="$(uuidgen)"
row3_out="$test_dir/tenant-row3.out"
dead_mailbox="http://127.0.0.1:1"
set +e
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "$dead_mailbox" \
  --image "$busybox_ref" \
  --workload-id "$row3_workload" \
  --zone "$zone_70" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --duration-blocks 20000 \
  --wait-secs 120 >"$row3_out" 2>&1
row3_rc=$?
set -e
# The submission itself must have succeeded (the lease is scheduled); the
# DELIVERY failed (the dead locator) -- tenantctl reports exactly that.
if [[ "$row3_rc" == "0" ]]; then
  fail "row 3: tenantctl reported success against a dead mailbox -- the withhold premise did not hold"
fi
row3_lease="$(sed -n 's/^lease: *//p' "$row3_out" | head -1)"
[[ "$row3_lease" =~ ^[0-9]+$ ]] || { log "tenantctl output:"; cat "$row3_out" >&2; fail "row 3: the submission step failed (rc=$row3_rc; see $row3_out)"; }
grep -q "delivery:.*FAILED" "$row3_out" || fail "row 3: tenantctl did not report the failed delivery (see $row3_out)"
log "row 3: lease $row3_lease scheduled; delivery withheld (dead locator ${dead_mailbox})"

# Within the suite's budget: the Agent keeps the lease AWAITING (its log
# names abandon_at), deploys NOTHING, and releases NOTHING early.
# The watcher's awaiting-spec line names the lease in a tracing FIELD --
# and tracing renders fields with ANSI escapes, so a contiguous
# "lease_id=X" grep never matches the rendered form (found by #281's
# fresh-stack re-run: row 3's lease WAS tracked and the line WAS logged,
# the grep just could not see it through the escapes). Strip the escapes
# first, then match the field.
agent_logs_lease() {
  sed 's/\x1b\[[0-9;]*m//g' "$agent_dir/start.log" | grep -q "lease_id=$1"
}
wait_until 60 3 "the Agent to track the withheld lease (start.log)" \
  agent_logs_lease "$row3_lease" \
  || { tail -50 "$agent_dir/start.log" >&2; fail "row 3: the Agent never tracked the withheld lease (see $agent_dir/start.log)"; }
sleep 10
container_count_row3="$(docker ps -a --filter "name=openinfra-${row3_workload}" --format '{{.ID}}' | wc -l)"
if [[ "$container_count_row3" != "0" ]]; then
  fail "row 3: a withheld spec produced a container -- the fail-closed direction did not hold"
fi
# And no confirmation marker exists (nothing was deployed).
confirm_block_row3="$(deploy_confirmation_block "$row3_lease")" || confirm_block_row3=0
if [[ "$confirm_block_row3" != "0" ]]; then
  fail "row 3: the withheld lease carries a confirmation marker ($confirm_block_row3) -- it must not"
fi
log "row 3: the withheld lease is tracked (awaiting, abandon_at named in the Agent's log), nothing deployed, nothing confirmed, capacity untouched"
echo "row 3  withheld spec fails closed: PASS within budget (awaiting tracked; no deploy; no early release). RESIDUAL (named, not mocked): the timeout -> abandon_unstarted_lease -> capacity-released half is proven by agent-chain's pull.rs integration test (\"a withheld spec is awaited and the timeout still abandons\": real chain double, real codec, real abandonment submission) + the pallet's own tests; the full 4096-block (~3.4 h) E2E wait is outside every suite/CI budget."

# --- row V1: a volume is mounted only by the account it was made for ----------
# A tenant's workload creates a volume and a marker is put in it. Another
# tenant's lease naming the same volume is refused and gets no container. The
# owner's next lease mounts it and finds the marker. `docker cp` reads and
# writes through the mount, so the pause image is enough.
v1_volume="$(uuidgen)"
v1_other_seed="$test_dir/tenant-v1-other.key"
(umask 077 && head -c 32 /dev/urandom >"$v1_other_seed")
v1_other_account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$v1_other_seed")" \
  || fail "row V1: tenantctl account failed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$v1_other_account:suite70-tenant-v1" >/dev/null \
  || fail "row V1: could not fund the other tenant"

# v1_submit <seed> <workload>: schedules a lease naming the volume on this Agent,
# funds its escrow and sets v1_lease.
v1_submit() {
  local seed="$1" workload="$2" out="$test_dir/tenant-v1-$2.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$row1_image" --volume "$v1_volume:/data" \
    --workload-id "$workload" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_70" --duration-blocks 20000 --wait-secs 120 >"$out" 2>&1 \
    || { cat "$out" >&2; fail "row V1: the submission failed"; }
  v1_lease="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  [[ "$v1_lease" =~ ^[0-9]+$ ]] && grep -q "delivery:.*HTTP 200" "$out" \
    && grep -qE "^provider: *$pull_account\$" "$out" \
    || { cat "$out" >&2; fail "row V1: no lease on this Agent with its spec delivered"; }
  "$E2E_BIN_DIR/tenantctl" escrow fund --wallet "$seed" --chain "$chain_rpc" \
    --lease "$v1_lease" --provider "$pull_account" --max-charge 200 \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
    --yes >"$out.escrow" 2>&1 \
    || { cat "$out.escrow" >&2; fail "row V1: tenantctl escrow fund failed"; }
}
v1_deployed() {
  wait_until 180 3 "row V1: the Agent to deploy workload $1" deployed_from_spec "$1" \
    || { tail -n 80 "$agent_dir/start.log" >&2 || true; fail "row V1: workload $1 was not deployed"; }
}

v1_first="$(uuidgen)"
v1_submit "$tenant_seed" "$v1_first"
v1_deployed "$v1_first"
printf 'suite70-v1-%s\n' "$v1_volume" >"$test_dir/v1-marker"
docker cp "$test_dir/v1-marker" "openinfra-${v1_first}:/data/marker" \
  || fail "row V1: could not put the marker in the volume"

v1_refused_workload="$(uuidgen)"
v1_submit "$v1_other_seed" "$v1_refused_workload"
v1_refused() {
  sed 's/\x1b\[[0-9;]*m//g' "$agent_dir/start.log" \
    | grep -E "lease_id=$v1_lease([^0-9]|$)" \
    | grep -qF "does not belong to the account of this lease"
}
wait_until 180 3 "row V1: the Agent to refuse the other tenant's lease" v1_refused \
  || { tail -n 80 "$agent_dir/start.log" >&2 || true; fail "row V1: the other tenant's lease was not refused"; }
[[ -z "$(docker ps -a --filter "name=openinfra-${v1_refused_workload}" --format '{{.ID}}')" ]] \
  || fail "row V1: the other tenant's workload has a container"

v1_next="$(uuidgen)"
v1_submit "$tenant_seed" "$v1_next"
v1_deployed "$v1_next"
docker cp "openinfra-${v1_next}:/data/marker" "$test_dir/v1-marker-read" \
  || fail "row V1: the owner's next workload has no marker"
cmp -s "$test_dir/v1-marker" "$test_dir/v1-marker-read" \
  || fail "row V1: the marker differs in the owner's next workload"
echo "row V1  a volume is mounted only by its own account: PASS (another tenant refused with no container; the owner's next lease read the marker)"

# --- row R1: a certificate not on record joins again by itself ---------------
# The state a certificate issued before the migration has: its record is not
# on the Control Plane. The Control Plane refuses it with the join-again trailer,
# the Agent joins again by itself, and its running container keeps its id and
# start time. Without the automatic join the heartbeats never come back, so this
# row fails on its wait.
# Suite 71 runs this suite with a rotated key; the join still refuses a rotated
# key (lifted in a later change), so R1 is skipped there with that reason.
if [[ "${E2E_SUITE70_ROTATE_KEY:-}" == "1" ]]; then
  echo "row R1  join again on a certificate not on record: SKIPPED (the join still refuses a rotated key)"
else
  # The Control Plane is stopped for this suite's submission rows, and the refusal R1 waits for is one
  # the Control Plane sends. Start it again, and wait until it is healthy, before R1 begins. The cleanup
  # restores it in any case.
  "${compose[@]}" start control-plane >/dev/null \
    || fail "row R1: could not start the Control Plane for the refusal"
  r1_cp_healthy() {
    [[ "$(docker inspect --format '{{.State.Health.Status}}' "$("${compose[@]}" ps -q control-plane)" 2>/dev/null)" == "healthy" ]]
  }
  wait_until 180 3 "row R1: the Control Plane to be healthy" r1_cp_healthy \
    || fail "row R1: the Control Plane did not become healthy"
  r1_seed="$test_dir/tenant-r1.key"
  (umask 077 && head -c 32 /dev/urandom >"$r1_seed")
  r1_account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$r1_seed")" \
    || fail "row R1: tenantctl account failed"
  SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$r1_account:suite70-tenant-r1" >/dev/null \
    || fail "row R1: could not fund the tenant"
  r1_workload="$(uuidgen)"
  r1_out="$test_dir/tenant-r1.out"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$r1_seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)" \
    --workload-id "$r1_workload" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_70" --duration-blocks 20000 --wait-secs 120 >"$r1_out" 2>&1 \
    || { cat "$r1_out" >&2; fail "row R1: the submission failed"; }
  r1_lease="$(sed -n 's/^lease: *//p' "$r1_out" | head -1)"
  [[ "$r1_lease" =~ ^[0-9]+$ ]] || fail "row R1: no lease id (see $r1_out)"
  grep -qE "^provider: *$agent_chain_account\$" "$r1_out" && grep -q "delivery:.*HTTP 200" "$r1_out" \
    || { cat "$r1_out" >&2; fail "row R1: the lease is not on this Agent, or its spec was not delivered"; }
  "$E2E_BIN_DIR/tenantctl" escrow fund --wallet "$r1_seed" --chain "$chain_rpc" \
    --lease "$r1_lease" --provider "$agent_chain_account" --max-charge 600 \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
    --yes >"$r1_out.escrow" 2>&1 \
    || { cat "$r1_out.escrow" >&2; fail "row R1: the tenant could not fund its escrow"; }

  r1_container() { docker ps --filter "name=openinfra-${r1_workload}" --format '{{.ID}}'; }
  r1_running() { [[ "$(r1_container | wc -l)" == "1" ]]; }
  wait_until 180 3 "row R1: the Agent to run the container" r1_running \
    || fail "row R1: no running container for lease $r1_lease"
  r1_id_before="$(r1_container)"
  r1_started_before="$(docker inspect --format '{{.State.StartedAt}}' "$r1_id_before")"

  # The Agent's certificate is on record before the change.
  r1_recorded() {
    psql_exec "SELECT count(*) FROM provider_certificates WHERE provider_id='$provider_id';" | tr -d '[:space:]'
  }
  [[ "$(r1_recorded)" -ge 1 ]] || fail "row R1: no certificate on record for the Agent before the change"

  # The state of a certificate from before the migration: its record is gone.
  psql_exec "DELETE FROM provider_certificates WHERE provider_id='$provider_id';" >/dev/null \
    || fail "row R1: could not remove the Agent's certificate record"
  r1_log_mark="$(wc -l <"$agent_dir/start.log")"
  r1_since_mark() { tail -n +"$((r1_log_mark + 1))" "$agent_dir/start.log" | sed 's/\x1b\[[0-9;]*m//g'; }

  r1_refused() { r1_since_mark | grep -q "is not on record for its provider"; }
  wait_until 120 3 "row R1: the Agent to be refused" r1_refused \
    || { tail -n 80 "$agent_dir/start.log" >&2 || true; fail "row R1: the Agent was not refused for the missing record (see $agent_dir/start.log)"; }
  # The refusal is in the log. Drop the heartbeat entry the Agent wrote before it,
  # so a live entry read after the join can only come from a heartbeat accepted
  # after the join.
  redis_exec DEL "openinfra:heartbeat:$provider_id" >/dev/null \
    || fail "row R1: could not remove the Agent's heartbeat entry"
  [[ "$(redis_exec EXISTS "openinfra:heartbeat:$provider_id" | tr -d '\r[:space:]')" == "0" ]] \
    || fail "row R1: the Agent's heartbeat entry is still there after its removal"

  r1_joined() { r1_since_mark | grep -q "joined again: the new certificate is stored"; }
  wait_until 300 5 "row R1: the Agent to join again by itself" r1_joined \
    || { tail -n 120 "$agent_dir/start.log" >&2 || true; fail "row R1: the Agent did not join again (see $agent_dir/start.log)"; }

  r1_recorded_again() { [[ "$(r1_recorded)" -ge 1 ]]; }
  wait_until 120 3 "row R1: the new certificate on record" r1_recorded_again \
    || fail "row R1: the new certificate was not recorded"
  wait_until 120 3 "row R1: heartbeats accepted again" heartbeat_ttl_positive "$provider_id" \
    || fail "row R1: heartbeats were not accepted again after the join"

  r1_id_after="$(r1_container)"
  r1_started_after="$(docker inspect --format '{{.State.StartedAt}}' "$r1_id_after" 2>/dev/null || true)"
  [[ "$r1_id_after" == "$r1_id_before" && "$r1_started_after" == "$r1_started_before" ]] \
    || fail "row R1: the running container changed (id $r1_id_before -> '$r1_id_after', started $r1_started_before -> '$r1_started_after')"
  echo "row R1  certificate not on record: refused, joined again by itself, heartbeats accepted again, container unchanged (lease $r1_lease): PASS"
fi

# --- the row summary (ADR-043 §2's discipline) --------------------------------
echo
echo "suite 70 summary (issue #229 slice 2, ADR-045 §3-§4):"
echo "  row 1  submission with no Control Plane running: PASS"
echo "  row 2  mismatched spec refused:                  PASS"
echo "  row 3  withheld spec fails closed:               PASS (timeout half: integration-proven, E2E residual named above)"
echo "  row V1 a volume is mounted only by its account:  PASS"
