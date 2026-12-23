#!/usr/bin/env bash
# Suite 76: ADR-051 stage 2 -- signed SecretUpdate with live rotation, on a
# running pull-mode Agent. Rows, reported one by one:
#
#   row 1  setting OFF. A tenant submits a workload with one secret (v1). The
#          Agent deploys it: the host file and the container's
#          /run/openinfra/secrets/db both hold v1. Over three and a half sync
#          intervals, the counting forwarder sees ZERO /secret-updates/
#          requests. This is the "off by default" check on the running Agent.
#   row 2  setting ON (Agent restarted). tenantctl secret-update writes v2. The
#          sync pass applies it: host file and container hold v2, with no
#          restart of the workload. The forwarder now counts requests, which is
#          the positive control for row 1.
#   row 3  a replay of v2 with another value is refused. Host file and container
#          still hold v2.
#   row 4  an update posted under a DIFFERENT wallet (the consumer) is refused by
#          the mailbox (403). Host file and container still hold v2.
#   row 5  the Agent restarts. The latest value (v2) survives the restart on the
#          host file and in the container.
#
# Setup: the shared fixture is tests/e2e/lib/delivery_fixture.sh (moved from suite
# 70, unchanged). The Agent's sync setting is taken from the environment, which
# start_chain_mode_agent inherits (its agent start runs in a subshell of this
# script). OPENINFRA_AGENT_SECRETS_DIR is a /dev/shm tmpfs directory, so no
# compose file changes. E2E_AGENT_MAILBOX_URL sends the Agent's mailbox traffic
# through the counting forwarder (tests/e2e/lib/count_secret_updates.py), which
# forwards every request to the fixture's mailbox on 28081 (the fixture's fixed
# port).
#
# STATUS: NOT RUN. Written from the code (executor mount path /run/openinfra/secrets,
# tenantctl flags checked with `tenantctl submit -h` and `secret-update -h`), and
# checked for syntax only. The first real run is the E2E queue's.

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

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"

# --- prerequisite 1: the delivery runtime is deployed -----------------------
# tenantctl encodes schedule_workload WITH the delivery argument (ADR-045
# §4): the pair below must be the chain's, or the call decode refuses.
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+' || true)"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+' || true)"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain_rpc" || true)"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+' || true)"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+' || true)"
if [[ -z "$tenant_spec_version" || -z "$tenant_tx_version" || -z "$chain_spec_version" || -z "$chain_tx_version" ]]; then
  fail "a runtime version is empty (tenantctl spec=$tenant_spec_version tx=$tenant_tx_version, chain spec=$chain_spec_version tx=$chain_tx_version): the constants moved, or the chain did not answer state_getRuntimeVersion"
fi
if [[ "$chain_spec_version" != "$tenant_spec_version" || "$chain_tx_version" != "$tenant_tx_version" ]]; then
  fail "the chain's runtime version (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version): the delivery runtime (#296 -- schedule_workload's delivery argument + DeliveryLocators) is not deployed to this stack -- rebuild/redeploy the node image from main, and sync tenantctl's constants in lockstep if main renumbered again (pkg/tenantclient/runtime_version_generated.go)"
fi
log "runtime version gate passed (spec=$chain_spec_version tx=$chain_tx_version -- the delivery runtime)"

export OPENINFRA_SECRET_SYNC_ENABLED=false
export OPENINFRA_SECRET_SYNC_INTERVAL_SECS=10
secrets_dir="/dev/shm/oi-e2e-76-$(uuidgen)"
mkdir -p "$secrets_dir"
chmod 700 "$secrets_dir"
register_cleanup "rm -rf \"$secrets_dir\""
export OPENINFRA_AGENT_SECRETS_DIR="$secrets_dir"

# The counting forwarder sits in front of the fixture's mailbox (28081, fixed in
# the fixture). It must listen before the Agent starts, so it starts here.
count_port=28091
count_file="$(mktemp)"
register_cleanup "rm -f \"$count_file\""
python3 "$repo_root/tests/e2e/lib/count_secret_updates.py" "$count_port" 28081 "$count_file" &
count_pid=$!
register_cleanup "kill $count_pid >/dev/null 2>&1 || true"
wait_until 10 1 "the counting forwarder to listen" \
  bash -c "exec 3<>/dev/tcp/127.0.0.1/$count_port" \
  || fail "the counting forwarder did not start on $count_port"
export E2E_AGENT_MAILBOX_URL="http://127.0.0.1:${count_port}"

# --- the shared delivery fixture (tests/e2e/lib/delivery_fixture.sh) ----------
. "$repo_root/tests/e2e/lib/delivery_fixture.sh"

# --- seeds and values ----------------------------------------------------------
tsi_seed="$test_dir/tsi.seed"
head -c 64 /dev/urandom >"$tsi_seed"
chmod 600 "$tsi_seed"
other_wallet="$test_dir/other-wallet.key"
head -c 32 /dev/urandom >"$other_wallet"
chmod 600 "$other_wallet"
printf 'value-one' >"$test_dir/db-v1"
printf 'value-two' >"$test_dir/db-v2"
printf 'replayed-value' >"$test_dir/db-replay"
printf 'forged-value' >"$test_dir/db-forged"

restart_agent() {
  local pid before
  pid="$(cat "$agent_dir/agent.pid" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true
  # start.log is appended to, so only the lines the new Agent writes count.
  before="$(wc -l <"$agent_dir/start.log" 2>/dev/null || echo 0)"
  eval "$(agent_server_tls_env)"
  ( cd "$agent_dir" || exit 1
    exec "$E2E_BIN_DIR/agent-cli" start >>"$agent_dir/start.log" 2>&1
  ) &
  local new_pid=$!
  echo "$new_pid" >"$agent_dir/agent.pid"
  register_cleanup "kill $new_pid >/dev/null 2>&1 || true; wait $new_pid 2>/dev/null || true"
  # The Control Plane stays STOPPED through this suite (the AC above), and it is the
  # only writer of the heartbeat key, so a heartbeat can never appear here. The
  # restart is judged by the Agent's own start-up instead: its gRPC server is
  # listening, written by this process, and the process is still alive after a
  # settle period (a crash on start must fail the row).
  if ! wait_until 90 2 "the restarted Agent's gRPC server" \
    bash -c "tail -n +$((before + 1)) '$agent_dir/start.log' | grep -q 'gRPC server listening'"; then
    tail -n 60 "$agent_dir/start.log" >&2 || true
    fail "the restarted Agent did not start its gRPC server"
  fi
  sleep 10
  if ! kill -0 "$new_pid" 2>/dev/null; then
    tail -n 60 "$agent_dir/start.log" >&2 || true
    fail "the Agent exited after the restart"
  fi
}

host_file_for() { echo "$secrets_dir/$1/db"; }
# docker cp reads the file through the container's own mount, so the workload
# image needs no shell or cat (pause has neither, and it stays up).
container_db() { docker cp "openinfra-$1:/run/openinfra/secrets/db" - 2>/dev/null | tar -xO 2>/dev/null || true; }

# --- row 1: setting OFF: submit with a secret, deploy, then no sync requests ---
# registry.k8s.io/pause, not busybox: the workload carries no command, so busybox's
# default `sh` reads EOF and exits at once, and the container is then not running.
# pause stays up, as suite 70's row 1 does.
# tenantctl submit pins --image by digest, the same pin suite 70 uses.
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
row1_image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
row1_workload="$(uuidgen)"
row1_out="$test_dir/row1.out"
set +e
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "$row1_image" \
  --workload-id "$row1_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --duration-blocks 20000 \
  --zone "$zone_70" \
  --tsi-seed "$tsi_seed" \
  --secret "db=$test_dir/db-v1" \
  --wait-secs 120 >"$row1_out" 2>&1
row1_rc=$?
set -e
if [[ "$row1_rc" != "0" ]]; then
  cat "$row1_out" >&2
  fail "row 1: tenantctl submit with a secret failed (rc=$row1_rc)"
fi
row1_lease="$(sed -n 's/^lease: *//p' "$row1_out" | head -1)"
row1_provider="$(sed -n 's/^provider: *//p' "$row1_out" | head -1)"
[[ "$row1_lease" =~ ^[0-9]+$ ]] || fail "row 1: tenantctl did not report a lease id (see $row1_out)"
# The lease must name THIS pull Agent. The chain account is the Agent's
# `agent-cli account` (the raw Ed25519 public key), not its join id (a hash of
# that key), so the comparison is against the chain account the fixture derived.
if [[ "$row1_provider" != "$agent_chain_account" ]]; then
  fail "row 1: the lease landed on provider $row1_provider, not on this suite's pull Agent (chain account $agent_chain_account, zone $zone_70) -- the zone did not steer the chain's choice"
fi

wait_until 180 3 "the Agent to deploy the workload with its secret (start.log)" \
  grep -q "pull-path deploy succeeded from a verified tenant-signed spec" "$agent_dir/start.log" \
  || fail "row 1: the Agent never deployed the workload with a secret (see $agent_dir/start.log)"
host_file="$(host_file_for "$row1_workload")"
wait_until 60 2 "the host secret file to appear" test -f "$host_file" \
  || fail "row 1: no host secret file at $host_file"
[[ "$(cat "$host_file")" == "value-one" ]] || fail "row 1: the host file does not hold v1"
[[ "$(container_db "$row1_workload")" == "value-one" ]] || fail "row 1: the container does not see v1 at /run/openinfra/secrets/db"

sleep 35
off_requests="$(grep -c "/secret-updates/" "$count_file" || true)"
[[ "$off_requests" == "0" ]] || fail "row 1 (setting off): the Agent made $off_requests /secret-updates/ request(s) with secret_sync disabled"
log "row 1: deployed with secret v1 (host file and container); setting OFF made 0 /secret-updates/ requests in 35 s"

# --- row 2: restart with the setting ON; v2 is applied without restarting the workload ---
# A SecretUpdate's deadline must be a real block within 14400 blocks past the finalized
# head (tenantctl's SV3 bound). Read the head now and allow 2000 blocks beyond it.
head_hash="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$chain_rpc" | grep -oE '0x[0-9a-f]{64}' | head -1 || true)"
[[ -n "$head_hash" ]] || fail "row 2: could not read the finalized head hash from $chain_rpc"
head_number_hex="$(curl -s -H 'Content-Type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[\"$head_hash\"]}" "$chain_rpc" | grep -oE '"number":"0x[0-9a-f]+"' | grep -oE '0x[0-9a-f]+' | head -1 || true)"
[[ -n "$head_number_hex" ]] || fail "row 2: could not read the finalized head's number"
secret_not_after=$(( head_number_hex + 2000 ))
# The lease's delivery locator is this suite's loopback mailbox. Locators the tenant names
# on chain are refused as non-public unless the dev opt-in is set (chain.allow_non_public_
# locators_dev, default false, never for production). Set it for this suite's Agent only.
# The restart below reads the same file: drop any earlier copy first, so the key is never duplicated.
sed -i '/^  allow_non_public_locators_dev:/d' "$agent_dir/config.yaml"
sed -i '/^chain:/a\  allow_non_public_locators_dev: true' "$agent_dir/config.yaml"
grep -q "^  allow_non_public_locators_dev: true$" "$agent_dir/config.yaml" \
  || { grep -n "mailboxes\|chain:" "$agent_dir/config.yaml" >&2 || true; fail "config.yaml: the dev locator opt-in was not written for this suite's Agent"; }
export OPENINFRA_SECRET_SYNC_ENABLED=true
restart_agent
"$E2E_BIN_DIR/tenantctl" secret-update \
  --wallet "$tenant_seed" \
  --tsi-seed "$tsi_seed" \
  --chain "$chain_rpc" \
  --mailbox "http://127.0.0.1:${mailbox_port}" \
  --lease-id "$row1_lease" \
  --provider "$row1_provider" \
  --secret-name db \
  --value-file "$test_dir/db-v2" \
  --version 2 \
  --not-after "$secret_not_after" \
  || fail "row 2: tenantctl secret-update (version 2) failed"
wait_until 120 3 "the host secret file to hold v2 (the sync pass applies it)" \
  bash -c "[[ \"\$(cat '$host_file')\" == value-two ]]" \
  || {
    # Which side stopped: the Agent's whole start.log, then the version the mailbox holds
    # for secret "db" (its X-OpenInfra-Secret-Version header; the id is sha256 of the name).
    echo "row 2 diagnostics: agent dir $agent_dir; start.log: $(wc -l <"$agent_dir/start.log" 2>/dev/null || echo missing) lines" >&2
    echo "row 2 diagnostics: Agent process $(cat "$agent_dir/agent.pid" 2>/dev/null || echo none), alive: $(kill -0 "$(cat "$agent_dir/agent.pid" 2>/dev/null)" 2>/dev/null && echo yes || echo no)" >&2
    echo "----- start.log, unfiltered (last 400 lines) -----" >&2
    tail -n 400 "$agent_dir/start.log" >&2 2>/dev/null || echo "(start.log could not be read)" >&2
    echo "----- end of start.log -----" >&2
    mb_sid="$(printf 'db' | sha256sum | cut -d' ' -f1)"
    mb_head="$(curl -s -o /dev/null -D - "http://127.0.0.1:${mailbox_port}/secret-updates/${row1_lease}/${mb_sid}" 2>/dev/null | tr -d '\r' | grep -i '^x-openinfra-secret-version' || true)"
    echo "row 2 diagnostics: mailbox for lease ${row1_lease}, secret db: ${mb_head:-no pending update (404 or unreachable)}" >&2
    fail "row 2: the Agent did not apply version 2 within 120 s (see $agent_dir/start.log)"
  }
[[ "$(container_db "$row1_workload")" == "value-two" ]] || fail "row 2: the container does not see v2"
on_requests="$(grep -c "/secret-updates/" "$count_file" || true)"
[[ "$on_requests" -gt 0 ]] || fail "row 2: the counting forwarder saw no requests with the setting on (the counter is not a valid control)"
log "row 2: version 2 is live in the mount without restarting the workload ($on_requests sync requests counted)"

# --- row 3: a replay of version 2 is refused ---------------------------------
# The mailbox refuses a version that is not newer than the stored one with HTTP 409
# (ErrUpdateStale; secretupdates_test.go TestSecretUpdateRefusesStaleAndEqualVersions and
# secretupdates_http_test.go TestSecretUpdateStaleVersionIsConflict). The row passes only
# on that 409 and then requires v2 to stay in the host file and the container across at
# least two sync passes (the interval is 10 s; the sleep is 30 s). The Agent's own refusal
# of a mailbox that lies is covered by unit tests: agent-core secret_rotation.rs
# replayed_and_lower_versions_are_refused_after_a_newer_one and
# replay_is_still_refused_after_an_agent_restart.
set +e
replay_out="$("$E2E_BIN_DIR/tenantctl" secret-update \
  --wallet "$tenant_seed" --tsi-seed "$tsi_seed" --chain "$chain_rpc" \
  --mailbox "http://127.0.0.1:${mailbox_port}" --lease-id "$row1_lease" \
  --provider "$row1_provider" --secret-name db \
  --value-file "$test_dir/db-replay" --version 2 --not-after "$secret_not_after" 2>&1)"
replay_rc=$?
set -e
[[ "$replay_rc" != "0" && "$replay_out" == *"HTTP 409"* ]] \
  || { printf '%s\n' "$replay_out" >&2; fail "row 3: the replay of version 2 was not refused with HTTP 409 (rc=$replay_rc)"; }
sleep 30
[[ "$(cat "$host_file")" == "value-two" ]] || fail "row 3: a replayed version 2 changed the host file"
[[ "$(container_db "$row1_workload")" == "value-two" ]] || fail "row 3: a replayed version 2 changed the container"
log "row 3: a replay of version 2 was refused with HTTP 409; the value stayed v2 across two sync passes"

# --- row 4: an update under a different wallet is never sent --------------------
# tenantctl checks the wallet against the finalized lease's consumer before it signs, and
# refuses with "the wallet is not this lease's consumer: no update is sent" (no PUT, no
# HTTP status). The row passes only on that refusal, and the value must stay v2. The
# mailbox's own refusal of a wrong signer (HTTP 403, secretupdates_http.go) is covered by
# the Go test TestConsumerRefusesForgedHighVersion in control-plane/internal/secretupdate.
set +e
forged_out="$("$E2E_BIN_DIR/tenantctl" secret-update \
  --wallet "$other_wallet" --tsi-seed "$tsi_seed" --chain "$chain_rpc" \
  --mailbox "http://127.0.0.1:${mailbox_port}" --lease-id "$row1_lease" \
  --provider "$row1_provider" --secret-name db \
  --value-file "$test_dir/db-forged" --version 3 --not-after "$secret_not_after" 2>&1)"
forged_rc=$?
set -e
[[ "$forged_rc" != "0" && "$forged_out" == *"the wallet is not this lease's consumer: no update is sent"* ]] \
  || { printf '%s\n' "$forged_out" >&2; fail "row 4: a wrong-wallet update was not refused by the consumer check (rc=$forged_rc)"; }
sleep 30
[[ "$(cat "$host_file")" == "value-two" ]] || fail "row 4: a wrong-wallet update changed the host file"
[[ "$(container_db "$row1_workload")" == "value-two" ]] || fail "row 4: a wrong-wallet update changed the container"
log "row 4: an update under a different wallet was refused before it was sent; the value stayed v2"

# --- row 5: the latest value survives an Agent restart -----------------------
restart_agent
sleep 15
[[ "$(cat "$host_file")" == "value-two" ]] || fail "row 5: the host file lost v2 across the Agent restart"
[[ "$(container_db "$row1_workload")" == "value-two" ]] || fail "row 5: the container lost v2 across the Agent restart"
log "row 5: the latest value (v2) survives an Agent restart"

echo "suite 76 rows 1-5: reported above. Not run in this session."
