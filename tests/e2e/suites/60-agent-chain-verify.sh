#!/usr/bin/env bash
# Suite 60: Provider Agent chain verification (issue #228 Phase A, ADR-044
# §3/§8, design §7.4) -- the E2E acceptance criteria Phase A can carry, run
# against the real Compose stack with a REAL disposable verify-mode Agent
# (chain_mode: verify, light_client source against the dev stack's chain per
# OQ5) and the real Control Plane push flow.
#
# The rows, reported row by row at the end per ADR-043 §2's discipline (a
# partial result is reported row by row, never as a single pass):
#
#   row 1  forged/unfinalized lease refused -- a lease that exists only
#          pre-finalization, or for ANOTHER provider, is refused with its
#          NAMED check. Phase A covers both named checks:
#            - lease_absent: a push whose lease_id has no finalized lease
#              (this also carries #228's "push-without-lease refused" row and
#              the "not yet finalized" reading -- a lease the verified
#              finalized head does not have surfaces as lease_absent, which
#              is what makes it a refusal rather than a hang, design §3.2);
#            - lease_provider_mismatch: a REAL on-chain lease of another
#              provider, pushed to this Agent (ADR-044's threat-table row:
#              the compromised pusher). Check 1's provider step fires before
#              any later check, so the mismatch row is deterministic even
#              after the lease's term has run on.
#   row 2  push-without-lease refused -- Phase A, same lease_absent row
#          (a DeployRequest whose lease was never created/finalized on chain).
#   row 3  push+pull deployed once -- PHASE B (ADR-044 §4, issue #228): a
#          disposable PULL-mode Agent (chain_mode: pull -- the finalized-chain
#          watch loop + fail-closed abandon on top of verify's checks) is the
#          suite's only schedulable candidate when a workload is submitted.
#          The Control Plane creates the lease and pushes the DeployRequest
#          (the only spec-delivery channel until #229 lands); the push path
#          verifies and deploys; the watcher discovers the SAME finalized
#          lease and converges on the local record. Deployed exactly once,
#          asserted three ways: the watcher's convergence log line for the
#          lease_id, the Control Plane's view (RUNNING, one container on this
#          Agent), and Docker (exactly one container for the workload).
#          Requires OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true
#          when starting the dev stack; Compose passes it to the Control Plane
#          and defaults it to false. See row 4's #281 context requirement.
#   row 4  restart resumes from chain state -- Phase A: the Agent is killed
#          LITERALLY (SIGKILL) between local RUNNING (the sled record the
#          executor persisted before deploy returned) and the on-chain
#          confirmation (the marker read from the chain is still 0 at the
#          kill), then restarted; the restart rescan resumes it and the
#          confirmation lands EXACTLY ONCE. This is ADR-044 required test 7's
#          E2E half -- the kill no unit test could carry.
#          CONTEXT REQUIREMENT (issue #281, filed from PR #280's finding (a)):
#          the confirmation extrinsic (confirm_deployed_by_provider) requires
#          a ScheduledLeases[lease_id] record, which only the ON-CHAIN
#          scheduling path (schedule_workload, gated by OnChainSchedulingEnabled)
#          creates. The dev-up target enables the chain flag after funding.
#          The orchestrator flag is a separate opt-in.
#          Run OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true make dev-up
#          so Compose passes it to the Control Plane. The variable defaults to
#          false, and without it the off-chain create_lease path leaves no
#          ScheduledLeases record. Assertions below remain exact.
#   row 5  off-mode equivalence -- STRUCTURAL, not self-provable from inside
#          this suite: it modifies no existing suite, and the dev-stack
#          wiring is opt-in/default-off (the Compose Agent keeps
#          chain_mode: off until enable-agent-chain-verify.sh runs). The row
#          is proven by a full matrix run (tests/e2e/run.sh runs 00/10/20/30/
#          40/50 unchanged against the rewired stack), reported as such.
#
#   row 6  a stop completes the lease on chain -- the Control Plane is the
#          consumer of the leases it schedules, so it must end them. Read from
#          finalized storage, never from the Control Plane's own record:
#            6a  the workload is stopped while it runs: the worker completes
#                the lease as part of the stop;
#            6b  the workload has already failed when its tenant stops it: the
#                lease janitor completes the lease. The chain is paused during
#                the janitor's first try, which fails, and a later sweep must
#                complete it.
#
# Fixture note (why the Compose provider-agent is stopped here): the suite
# must control WHICH provider receives the lease, because the restart row
# needs the deploy to land on an Agent this suite owns and can kill. The
# ranker is steered by placement zone (workloadctl submit --zone, see the
# zones below), and a chain_mode=off Compose Agent would silently accept unverified pushes
# -- so the always-on provider-agent (and -2/-3 under the multi-node profile)
# are stopped for the suite's duration and their heartbeat TTLs awaited out
# (45 s default, providerjoin.DefaultReconcilerConfig's sibling TTL), which
# drops them from the schedulable directory (agentmanager.Directory filters
# on a fresh heartbeat). Suite 20 sets the precedent for stopping/starting
# stack services from a suite; cleanup restores them on EXIT regardless of
# pass/fail. The disposable verify Agents join like every other suite's
# disposable providers (00-happy-path's start_provider_agent shape).
#
# Infra gating: this suite needs the FULL stack (make dev-up) -- it fails
# fast at require_stack_up when the stack is not up, before building
# anything, exactly like suites 00/10/20. CI's e2e-migrations job runs only
# suite 30 (the one suite with no Substrate/Agent dependency); the full
# matrix, suite 60 included, runs locally against a live stack -- the same
# posture as every other suite here. The light client syncs from RAW genesis
# (the mode slice 1's live integration ran on); on a long-lived chain that
# walk is the slow part -- the node-side checkpoint is residual #274, named
# in the sync bounds' failure messages rather than papered over.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Gating first, building second: a run without the stack pays nothing.
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
ensure_chainverify_tool
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- precondition: the running Control Plane schedules on chain -------------
# Row 4's confirmation (confirm_deployed_by_provider) fails UnknownLease for a
# lease with no ScheduledLeases record, and only the on-chain scheduling path
# writes one. A stack started without the orchestrator flag would otherwise
# run for minutes and end in "the restarted Agent never confirmed the lease".
# Read the flag from the container the stack is actually running.
cp_container="$("${compose[@]}" ps -q control-plane 2>/dev/null | head -n1)"
[[ -n "$cp_container" ]] || fail "the control-plane container is not running (make dev-up first)"
cp_onchain_flag="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$cp_container" \
  | sed -n 's/^OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=//p' | tr -d '[:space:]')"
[[ "$cp_onchain_flag" == "true" ]] \
  || fail "this suite needs the Control Plane to schedule on chain, but OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED='${cp_onchain_flag:-unset}' in the running container. Restart the stack with: OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED=true make dev-up (the off-chain create_lease path leaves no ScheduledLeases record, so row 4's confirmation cannot land)"

# --- fixture: a deterministic candidate set (see the header note) -----------
# Every always-on Compose provider is stopped for the suite's duration; the
# ones actually running are remembered and restored by cleanup.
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

# --- placement zones: steering the CHAIN's scheduling decision ---------------
# With on-chain scheduling the chain, not the Control Plane's ranker, picks the
# provider, and its candidate set has no liveness: stopping the always-on
# Compose Agents does not remove them from it (they stay Active with a
# standing offer). Each disposable Agent therefore declares its own zone
# (E2E_AGENT_ZONE, in its join capabilities and its on-chain offer), and the
# submission names it (workloadctl submit ... --zone), so the decision can only
# land on the Agent the row is about.
#
# The zone name carries a per-run suffix: the chain keeps every earlier run's
# disposable Agents as Active providers with a standing offer (no liveness, and
# nothing deregisters them), so a fixed zone name would let the pallet pick a
# stale Agent from an earlier run of this very suite -- which is exactly what a
# "placed on <some other provider>" failure looks like. A fresh name per run
# leaves exactly one candidate in the zone. (<= 64 bytes, MaxZoneLen.)
zone_run="$(date +%s)-$RANDOM"
zone_a="e2e-60-a-$zone_run"
zone_c="e2e-60-c-$zone_run"

# --- the chain spec: the dev stack's own chain, exported from its node ------
# openinfra-dev is the chain the Compose control-plane writes its leases to
# (--chain=openinfra-dev on blockchain-node); a verify-mode Agent in this
# stack must see THAT chain, or every push would refuse lease_absent. The
# boot node is the node's own p2p identity (discovered from its startup log;
# the node service does not pin --node-key), in the host-view multiaddr
# because this suite's disposable Agents run as host processes.
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id (see the helper's message)"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed (needs the running node image + the dev sudo key from make dev-up)"
log "chain spec exported (openinfra-dev, boot peer $peer_id, RAW genesis -- checkpoint warp-sync is residual #274)"

# --- the verify-mode Agent (row 1/2/4's subject) -----------------------------
# (start_chain_verify_agent registers the work dir's cleanup itself, the same
# way start_provider_agent does.)
agent_a_dir="$(mktemp -d)"
agent_a_port=$((50120 + ${OPENINFRA_PORT_OFFSET:-0}))
provider_id_a="$(E2E_AGENT_ZONE="$zone_a" start_chain_verify_agent "$agent_a_dir" "$agent_a_port" "$chain_spec_path" "$agent_a_dir/agent.pid")" \
  || fail "verify agent A failed to join/start"
log "verify agent A joined as $provider_id_a (chain_mode: verify, light_client, port $agent_a_port)"

# A lease_id the chain's lease sequence can never reach (it counts from 1 per
# AssignLease; a suite run assigns single digits) -- the push-without-lease /
# never-finalized push of rows 1-2.
forged_lease_id=999999999

# wait_agent_chain_synced <port> <label>: the Agent has no sync-progress log;
# the readiness refusal IS the signal (design §3.2). A forged push refuses
# with chain_readiness until the light client can answer the readiness gate,
# then with lease_absent once it is synced -- the transition to lease_absent
# is both the synced signal and row 2's assertion (the verdict is captured by
# the caller and re-asserted there). Bounded at 300 s; on timeout the failure
# names #274 (the RAW-genesis walk on a long-lived chain is the slow part).
wait_agent_chain_synced() {
  local port="$1" label="$2" waited=0 output rc
  while (( waited < 300 )); do
    set +e
    output="$(forge_deploy_push "$port" "e2e-sync-probe" "$forged_lease_id" 2>&1)"
    rc=$?
    set -e
    case "$output" in
      *lease_absent*) return 0 ;;
      *chain_readiness*) sleep 5; waited=$((waited + 5)); continue ;;
    esac
    if (( rc == 2 )); then
      # Transport: the daemon is not listening yet (or died) -- keep waiting
      # within the bound; the caller's later assertions catch a real death.
      sleep 3; waited=$((waited + 3)); continue
    fi
    log "unexpected verdict probing $label's chain readiness: $output"
    return 1
  done
  log "timed out after ${waited}s waiting for $label's light client to sync (RAW genesis walk on a long-lived chain -- residual #274, the node-side checkpoint)"
  return 1
}

wait_agent_chain_synced "$agent_a_port" "agent A" \
  || fail "agent A's light client never synced within the bound (see the message above)"
# Row 1 (lease_absent half) + row 2: re-assert the probe's verdict explicitly.
probe_output="$(forge_deploy_push "$agent_a_port" "e2e-forged-no-lease" "$forged_lease_id")" \
  || fail "the forged push to agent A could not be delivered (transport): $probe_output"
grep -q "FailedPrecondition" <<<"$probe_output" || fail "push-without-lease was not refused FAILED_PRECONDITION: $probe_output"
grep -q "lease_absent (lease_id=$forged_lease_id," <<<"$probe_output" \
  || fail "push-without-lease was not refused with the named lease_absent check: $probe_output"
log "row 1/2: push-without-lease (lease_id=$forged_lease_id, never finalized on this chain) refused lease_absent -- FAILED_PRECONDITION, named check"

# --- the real push flow under verify (rows 1b/4's lease) ---------------------
# 3600 s, not 00-happy-path's 300 s: this suite's kill/restart/resync window
# must not race the lease's natural end (check 1's lease_expired and the
# restart scan's terminal-lease cleanup are both legitimate behaviours that
# would confound the rows under test).
create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-chain-verify")"
user_id="$(sed -n 's/^user_id: //p' <<<"$create_user_output")"
api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$user_id" =~ ^[0-9a-f-]{36}$ ]] || fail "create-user did not return a user_id"
[[ "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user did not return an api_key"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';\" >/dev/null 2>&1 || true"

deploy_image="registry.k8s.io/pause:3.9"
docker pull -q "$deploy_image" >/dev/null
deploy_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$deploy_image")"

cd "$repo_root"
submit_output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$deploy_image_ref" 0.1 64 0 3600 --zone "$zone_a")"
workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_output")"
[[ "$workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"
register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$workload_id';\" >/dev/null 2>&1 || true"

# The earliest success anchor: the handler enqueues the confirmation AFTER
# the executor returned Ok -- which happens only after the engine's start +
# inspect confirmed the container running AND the sled record (lease_id ->
# container, phase Running) was persisted (design §4.1's ordering). Killing
# on this log line is therefore "between local RUNNING and the confirmation"
# by construction -- and strictly before the marker can exist: finality needs
# at least one block, the kill lands within the log poll's bound.
if ! wait_until 180 1 "agent A to start the container and enqueue its deploy confirmation" \
  grep -q "deploy confirmation enqueued" "$agent_a_dir/start.log"; then
  cat "$agent_a_dir/start.log" >&2 || true
  refusal="$(registry_refusal "$workload_id")"
  [[ -z "$refusal" ]] || fail "a registry refused an image pull (an anonymous pull limit, not a product fault), so agent A started no container; last Control Plane line: $refusal"
  fail "agent A never enqueued a confirmation (the verified deploy did not succeed?)"
fi

# --- row 4: the literal kill, the restart, the exactly-once confirmation -----
# Both scheduling flags must be on (see row 4 above, #281). The off-chain
# create_lease path leaves no ScheduledLeases record, so the restarted Agent
# cannot confirm that lease. Keep the confirmation assertion unconditional.
agent_a_pid="$(cat "$agent_a_dir/agent.pid")"
kill -9 "$agent_a_pid"
wait "$agent_a_pid" 2>/dev/null || true
log "agent A (pid $agent_a_pid) SIGKILLed between local RUNNING and the chain confirmation"

# The kill landed in the window iff the marker is still 0 -- read from the
# chain, not inferred (AGENTS.md's authoritative-source rule). A non-zero
# marker here means finality beat the kill (pathological chain): the row was
# not exercised, and the suite says so instead of passing quietly.
lease_id="$(psql_exec "SELECT lease_id FROM workloads WHERE workload_id='$workload_id';" | tr -d '[:space:]')"
[[ "$lease_id" =~ ^[0-9]+$ ]] || fail "the workload has no on-chain lease_id (lease_id='$lease_id')"
marker_at_kill="$(deploy_confirmation_block "$lease_id")" || fail "cannot read the confirmation marker from the chain"
[[ "$marker_at_kill" == "0" ]] \
  || fail "the confirmation marker was already $marker_at_kill at kill time -- the kill missed the RUNNING-to-confirmation window; rerun (a soft pass here would prove nothing)"

# Restart the same Agent: same work dir (sled state, identity, chain config),
# fresh daemon. Its light client re-syncs from genesis (a new process has no
# carried state); the restart rescan retries on a 30 s cadence until it can
# answer (agent-cli's spawn), then resumes the unconfirmed lease.
( cd "$agent_a_dir" || exit 1
  eval "$(agent_server_tls_env)"
  exec "$E2E_BIN_DIR/agent-cli" start >"$agent_a_dir/start2.log" 2>&1
) &
agent_a_pid=$!
echo "$agent_a_pid" >"$agent_a_dir/agent.pid"
register_cleanup "kill $agent_a_pid >/dev/null 2>&1 || true; wait $agent_a_pid 2>/dev/null || true"

wait_until 300 2 "agent A's restart rescan completed" \
  grep -q "restart rescan complete" "$agent_a_dir/start2.log" \
  || { cat "$agent_a_dir/start2.log" >&2 || true; fail "the restart rescan never completed (light client never synced? residual #274)"; }
wait_until 300 2 "agent A's restarted daemon confirms the lease on chain" \
  grep -q "deploy confirmation landed on chain" "$agent_a_dir/start2.log" \
  || { cat "$agent_a_dir/start2.log" >&2 || true; fail "the restarted Agent never confirmed the lease (bounded attempts exhausted? see the rescan message above -- residual #274 names the sync gap)"; }

confirmation_block="$(deploy_confirmation_block "$lease_id")" || fail "cannot read the confirmation marker from the chain"
[[ "$confirmation_block" =~ ^[1-9][0-9]*$ ]] \
  || fail "the confirmation marker is '$confirmation_block' after the restarted Agent reported it landed -- the chain disagrees with the Agent's re-read"
# Exactly once: the marker is stable (the pallet's replay check keeps the
# first confirmation's block) and the restarted daemon logged exactly one
# landing for it.
sleep 15
marker_stability="$(deploy_confirmation_block "$lease_id")" || fail "cannot re-read the confirmation marker"
[[ "$marker_stability" == "$confirmation_block" ]] \
  || fail "the confirmation marker moved ($confirmation_block -> $marker_stability): the pallet's first-write-wins did not hold"
landed_count="$(grep -c "deploy confirmation landed on chain" "$agent_a_dir/start2.log" || true)"
[[ "$landed_count" == "1" ]] \
  || fail "the confirmation landed $landed_count times after restart, expected exactly 1"
log "row 4: SIGKILL between RUNNING and confirmation -> restart -> rescan resumed it; marker $confirmation_block landed EXACTLY ONCE (chain-read, stability-checked)"

# --- the Control Plane side of the same deploy (row 4's other half) ----------
# The kill may have severed the in-flight gRPC response before the Control
# Plane observed success; its DEPLOYING retry + the Agent's own idempotency
# (reserve_workload -> Existing -> reconcile) recover the workload to RUNNING
# -- the lost-response path ADR-044 §6's restart discipline exists for.
state="" get_output=""
for _ in $(seq 1 40); do
  get_output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" get "$workload_id" 2>/dev/null)" || true
  state="$(sed -n 's/^state: //p' <<<"$get_output")"
  [[ "$state" == "WORKLOAD_STATE_RUNNING" || "$state" == "WORKLOAD_STATE_FAILED" ]] && break
  sleep 3
done
[[ "$state" == "WORKLOAD_STATE_RUNNING" ]] || fail "workload $workload_id never reached RUNNING after the restart (last state: $state; $get_output)"
container_id="$(sed -n 's/^container_id: //p' <<<"$get_output")"
cp_provider_id="$(sed -n 's/^provider_id: //p' <<<"$get_output")"
register_cleanup "docker rm -f \"$container_id\" >/dev/null 2>&1 || true"
[[ -n "$container_id" ]] || fail "RUNNING workload has no container_id"
[[ "$cp_provider_id" == "$provider_id_a" ]] \
  || fail "the workload was placed on $cp_provider_id, not on this suite's verify agent $provider_id_a (zone $zone_a) -- the chain chose another candidate in that zone, or the zone was not on the offer; see the on-chain scheduling decision line in the Control Plane log (was another provider restarted mid-suite?)"
[[ "$(docker inspect --format='{{.State.Running}}' "$container_id" 2>/dev/null)" == "true" ]] || fail "reported container is not actually running"
log "the verified deploy is RUNNING in the Control Plane's view too (container $container_id on $cp_provider_id)"

# Stop flows through the same restarted Agent: `stop` is exempt from chain
# verification (ADR-028/§3.1 -- the disconnect-style exemption the design
# keeps), so this also pins that exemption end to end.
OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload_id" >/dev/null
stop_state=""
for _ in $(seq 1 20); do
  stop_state="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" get "$workload_id" 2>/dev/null | sed -n 's/^state: //p')" || true
  [[ "$stop_state" == "WORKLOAD_STATE_STOPPED" || "$stop_state" == "WORKLOAD_STATE_FAILED" ]] && break
  sleep 3
done
[[ "$stop_state" == "WORKLOAD_STATE_STOPPED" ]] || fail "workload $workload_id never reached STOPPED (last state: $stop_state)"
wait_until 90 1 "container $container_id removed after stop" \
  bash -c "! docker inspect \"$container_id\" >/dev/null 2>&1" \
  || fail "container $container_id still present after StopWorkload reported STOPPED"
log "stop passed through the verify-mode Agent (exempt from chain checks, as designed)"

# --- row 6a: the stop completed the lease on chain ---------------------------
wait_until_reporting 60 3 "lease $lease_id of the stopped workload to be Completed on chain" -- \
  lease_state_is "$lease_id" Completed \
  || fail "the Control Plane reports workload $workload_id STOPPED, but its lease $lease_id is not Completed on the finalized chain"
log "row 6a: the stop completed lease $lease_id on chain (finalized read)"

# --- row 1b: a real lease of ANOTHER provider, pushed to this Agent ----------
# Agent B: a second disposable verify Agent with its own identity (its own
# on-chain account). The lease from the run above names agent A's account;
# pushing it to B must refuse lease_provider_mismatch -- check 1's provider
# step, strictly before the state/expiry/hash checks, so the row is
# deterministic regardless of the lease's term by now. B joins like any other
# disposable provider (its heartbeat must stay fresh or the disconnect gate
# would refuse the push before the chain checks ever run); no further
# submissions happen after this point, so B's schedulability is irrelevant.
agent_b_dir="$(mktemp -d)"
agent_b_port=$((50121 + ${OPENINFRA_PORT_OFFSET:-0}))
provider_id_b="$(start_chain_verify_agent "$agent_b_dir" "$agent_b_port" "$chain_spec_path" "$agent_b_dir/agent.pid")" \
  || fail "verify agent B failed to join/start"
wait_agent_chain_synced "$agent_b_port" "agent B" \
  || fail "agent B's light client never synced within the bound"

mismatch_output="$(forge_deploy_push "$agent_b_port" "e2e-forged-mismatch" "$lease_id")" \
  || fail "the forged push to agent B could not be delivered (transport): $mismatch_output"
grep -q "FailedPrecondition" <<<"$mismatch_output" || fail "another provider's lease was not refused FAILED_PRECONDITION: $mismatch_output"
grep -q "lease_provider_mismatch (lease_id=$lease_id," <<<"$mismatch_output" \
  || fail "another provider's lease (naming $provider_id_a) was not refused with the named lease_provider_mismatch check: $mismatch_output"
log "row 1b: lease $lease_id (provider $provider_id_a) pushed to agent B ($provider_id_b) refused lease_provider_mismatch -- FAILED_PRECONDITION, named check"

# --- row 3: push+pull deployed exactly once (Phase B, ADR-044 §4) -----------
# Agent C: a disposable PULL-mode Agent (chain_mode: pull -- the finalized-
# chain watch loop + fail-closed abandon on top of verify's checks; ADR-044
# §5 drops the Control Plane disconnect gate for new work in this mode, the
# chain's readiness gate being what gates it). The ranker is not steerable
# from a suite, so C must be the ONLY schedulable candidate when the workload
# is submitted: agents A and B (verify mode, they have carried rows 1/2/4 and
# 1b) are stopped and their heartbeat TTLs awaited out -- the same fixture
# discipline the suite's header applies to the always-on Compose agents.
agent_c_dir="$(mktemp -d)"
agent_c_port=$((50122 + ${OPENINFRA_PORT_OFFSET:-0}))
provider_id_c="$(E2E_AGENT_ZONE="$zone_c" start_chain_mode_agent "$agent_c_dir" "$agent_c_port" "$chain_spec_path" "$agent_c_dir/agent.pid" "pull")" \
  || fail "pull agent C failed to join/start"
log "pull agent C joined as $provider_id_c (chain_mode: pull, light_client, port $agent_c_port)"
wait_agent_chain_synced "$agent_c_port" "agent C" \
  || fail "agent C's light client never synced within the bound"
# The watcher is running: its startup line is the anchor (a pull agent that
# never started its watch loop would pass nothing below).
wait_until 60 1 "agent C's pull watcher started" \
  grep -q "pull watcher started" "$agent_c_dir/start.log" \
  || { cat "$agent_c_dir/start.log" >&2 || true; fail "agent C's pull watcher never started"; }

# Retire A and B from the schedulable directory (kill + TTL expiry), so the
# workload below can only land on C.
kill "$(cat "$agent_a_dir/agent.pid")" 2>/dev/null || true
kill "$(cat "$agent_b_dir/agent.pid")" 2>/dev/null || true
# A shell function is called directly, never through `bash -c`: a fresh bash
# does not inherit heartbeat_ttl_expired, so the check would fail (127) on
# every poll and the wait would time out even after the TTLs had expired.
both_heartbeats_expired() { heartbeat_ttl_expired "$1" && heartbeat_ttl_expired "$2"; }
wait_until 150 5 "agents A and B's heartbeat TTLs expire (C must be the only candidate)" \
  both_heartbeats_expired "$provider_id_a" "$provider_id_b" \
  || fail "agents A/B's heartbeats never expired after their stop -- is another candidate live?"

# A fresh workload through the real Control Plane flow (the suite's user from
# the row 1b/4 section): the CP creates the lease on chain, activates it, and
# pushes the DeployRequest -- the only spec-delivery channel until #229 lands
# (ADR-044 §4's named boundary: the watcher tracks discovered leases as
# awaiting-spec; the verified push remains the deploy trigger).
submit_output_c="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$deploy_image_ref" 0.1 64 0 3600 --zone "$zone_c")"
workload_id_c="$(sed -n 's/^workload_id: //p' <<<"$submit_output_c")"
[[ "$workload_id_c" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"
register_cleanup "psql_exec \"DELETE FROM workloads WHERE workload_id='$workload_id_c';\" >/dev/null 2>&1 || true"

# The verified push deployed it (the handler's success anchor: executor Ok,
# local RUNNING persisted, confirmation enqueued).
wait_until 180 1 "agent C deployed the workload (verified push)" \
  grep -q "deploy confirmation enqueued" "$agent_c_dir/start.log" \
  || { cat "$agent_c_dir/start.log" >&2 || true; fail "agent C never deployed the workload (the verified push did not succeed?)"; }

# The watcher discovered the SAME lease and converged on the local record:
# push+pull -> ONE deployment (#228's dual-mode AC, watcher half). The
# lease_id comes from the CP's own record (the authoritative off-chain store);
# the convergence line must carry it (same log line: grep converged | grep
# lease_id).
lease_id_c="$(psql_exec "SELECT lease_id FROM workloads WHERE workload_id='$workload_id_c';" | tr -d '[:space:]')"
[[ "$lease_id_c" =~ ^[0-9]+$ ]] || fail "the workload has no on-chain lease_id (lease_id='$lease_id_c')"
# The logger colours structured field names, so the field is matched after
# log_grep strips the colour codes (a raw grep for lease_id= never matches).
converged_on_lease() { log_grep "$1" 'converged' | grep -q "lease_id=$2"; }
wait_until 300 2 "agent C's pull watcher converged on lease $lease_id_c (push+pull -> one deployment)" \
  converged_on_lease "$agent_c_dir/start.log" "$lease_id_c" \
  || { cat "$agent_c_dir/start.log" >&2 || true; fail "agent C's watcher never converged on lease $lease_id_c (did it discover the lease at all? -- check the watcher's scan-cycle logs above)"; }
log "row 3 (watcher half): agent C's pull watcher converged on lease $lease_id_c -- the pull side saw the finalized lease and did NOT create a second deployment"

# The Control Plane's view: RUNNING, on THIS agent, with one container.
state_c="" get_output_c=""
for _ in $(seq 1 40); do
  get_output_c="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" get "$workload_id_c" 2>/dev/null)" || true
  state_c="$(sed -n 's/^state: //p' <<<"$get_output_c")"
  [[ "$state_c" == "WORKLOAD_STATE_RUNNING" || "$state_c" == "WORKLOAD_STATE_FAILED" ]] && break
  sleep 3
done
[[ "$state_c" == "WORKLOAD_STATE_RUNNING" ]] || fail "workload $workload_id_c never reached RUNNING (last state: $state_c; $get_output_c)"
container_id_c="$(sed -n 's/^container_id: //p' <<<"$get_output_c")"
cp_provider_id_c="$(sed -n 's/^provider_id: //p' <<<"$get_output_c")"
register_cleanup "docker rm -f \"$container_id_c\" >/dev/null 2>&1 || true"
[[ -n "$container_id_c" ]] || fail "RUNNING workload has no container_id"
[[ "$cp_provider_id_c" == "$provider_id_c" ]] \
  || fail "the workload was placed on $cp_provider_id_c, not on this suite's pull agent $provider_id_c (zone $zone_c) -- see the on-chain scheduling decision line in the Control Plane log"
[[ "$(docker inspect --format='{{.State.Running}}' "$container_id_c" 2>/dev/null)" == "true" ]] || fail "reported container is not actually running"
# Exactly ONE container for the workload: the executor names it
# openinfra-{workload_id} deterministically, so the count IS the
# deployed-once proof at the Docker layer.
container_count_c="$(docker ps -a --filter "name=openinfra-${workload_id_c}" --format '{{.ID}}' | wc -l)"
[[ "$container_count_c" == "1" ]] \
  || fail "expected exactly 1 container for workload $workload_id_c (push+pull deployed once), found $container_count_c"
log "row 3: push+pull deployed EXACTLY ONCE -- container $container_id_c RUNNING on $cp_provider_id_c, workload RUNNING in the Control Plane's view, watcher converged on lease $lease_id_c"

# --- row 6b: the janitor completes the lease of a failed workload ------------
# The container is removed, not killed: a pull-mode Agent starts a killed one
# again. The Agent then reports the workload lost and it ends FAILED, which
# keeps its lease until the tenant asks for the stop.
docker rm -f "$container_id_c" >/dev/null || fail "could not remove container $container_id_c"
wait_until 120 3 "workload $workload_id_c to be FAILED after its container was removed" \
  workload_state_is "$workload_id_c" FAILED \
  || fail "workload $workload_id_c is $(workload_state "$workload_id_c"), expected FAILED after its container was removed"
state_before_stop="$(lease_state_on_chain "$lease_id_c")" || fail "cannot read lease $lease_id_c from the chain"
[[ "$state_before_stop" == "Active" ]] \
  || fail "lease $lease_id_c is $state_before_stop before the tenant's stop, expected Active: row 6b would prove nothing"

chain_container="$(service_container_id blockchain-node)"
register_cleanup "docker unpause $chain_container >/dev/null 2>&1 || true"
docker pause "$chain_container" >/dev/null
OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload_id_c" >/dev/null \
  || fail "the tenant's stop of failed workload $workload_id_c was refused while the chain was paused"
# A sweep reads the least recently checked lease first. This one goes first, so
# that leases left by earlier suites, each waiting 45 s for the paused chain,
# do not prolong the pause.
psql_exec "UPDATE workloads SET lease_checked_at=NULL WHERE workload_id='$workload_id_c';" >/dev/null

# janitor_logged <message> <text> -- the Control Plane logged <message> with
# <text> for this workload.
janitor_logged() {
  docker logs "$cp_container" 2>&1 | grep -F "$1" | grep -F "$workload_id_c" | grep -F "$2" >/dev/null
}
wait_until 240 3 "the janitor's first try on lease $lease_id_c to fail" \
  janitor_logged "on-chain lease release failed" "$lease_id_c" \
  || fail "the lease janitor never reported a failed try on lease $lease_id_c while the chain was paused"
docker unpause "$chain_container" >/dev/null
wait_service_healthy blockchain-node 60 || fail "blockchain-node did not become healthy again after the pause"
log "row 6b: the janitor's first try on lease $lease_id_c failed while the chain was paused; the chain runs again"

wait_until_reporting 300 5 "the janitor to complete lease $lease_id_c on chain" -- \
  lease_state_is "$lease_id_c" Completed \
  || fail "the lease janitor did not complete lease $lease_id_c on the finalized chain within 300 s after its first try failed"
wait_until 60 3 "the janitor to record the end of lease $lease_id_c" \
  janitor_logged "on-chain lease handled" "outcome=ended" \
  || fail "lease $lease_id_c is Completed on chain, but the janitor never logged that it ended it"
log "row 6b: a later sweep completed lease $lease_id_c on chain (finalized read)"

# --- the row-by-row report (ADR-043 §2) --------------------------------------
echo
echo "===== issue #228 Phase A+B E2E rows (reported row by row, ADR-043 §2) ====="
echo "row 1  forged/unfinalized lease refused:            PASS -- lease_provider_mismatch on a real lease of another provider; lease_absent for a lease the verified finalized head does not have (the 'not yet finalized' reading: reads target the finalized head only, design §3.2/§3.3)"
echo "row 2  push-without-lease refused:                  PASS -- lease_absent, named check, FAILED_PRECONDITION (lease_id=$forged_lease_id)"
echo "row 3  push+pull deployed once:                     PASS -- pull-mode Agent C watched the finalized lease (watcher convergence logged for lease $lease_id_c), the verified push deployed it, ONE deployment: container $container_id_c RUNNING on $cp_provider_id_c, workload RUNNING, exactly 1 container at the Docker layer. The pull path dispatched nothing itself: the spec-delivery channel is #229-gated (ADR-044 §4's named boundary) -- until it lands, the verified push remains the deploy trigger and the watcher's job is discovery + dedupe + fail-closed abandon"
echo "row 4  restart resumes from chain state:            PASS -- literal SIGKILL between local RUNNING and the confirmation (marker 0 at kill, chain-read), restart, rescan resumed, confirmation landed EXACTLY ONCE (block $confirmation_block, stability-checked)"
echo "row 6  a stop completes the lease on chain:         PASS -- 6a: lease $lease_id Completed with the stop of a running workload; 6b: lease $lease_id_c, whose workload had failed, Completed by the lease janitor after its first try failed (finalized reads)"
echo "row 5  off-mode equivalence (00/10/20/40/50 unchanged): STRUCTURAL -- this suite modifies no existing suite; the dev-stack wiring is opt-in/default-off (chain_mode off until enable-agent-chain-verify.sh). Proven by a full matrix run (tests/e2e/run.sh), not self-provable from inside this suite."
echo
echo "E2E agent-chain-verify suite PASSED (Phase A rows + Phase B row 3 + row 6; reported row by row per ADR-043 §2)"
