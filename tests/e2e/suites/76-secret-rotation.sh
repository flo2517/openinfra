#!/usr/bin/env bash
# Suite 76: ADR-051 stage 2 -- signed SecretUpdate with live rotation, on a
# running pull-mode Agent with secret_sync enabled. Rows, reported one by one:
#
#   row 1  a tenant submits a workload with one secret (v1), tenantctl submit
#          --tsi-seed --secret. The Agent deploys it. The host file and the
#          container's /run/openinfra/secrets/db both hold v1.
#   row 2  tenantctl secret-update writes version 2. Within a few sync
#          intervals the host file and the container both hold v2.
#   row 3  a replay of version 2 with another value is refused. The host file
#          and the container still hold v2.
#
# Not covered here: the "setting off" row. The mailbox does not log requests,
# and the shared fixture starts the Agent on a fixed mailbox port, so a count
# of requests needs a fixture hook first. The settings test covers the default.
#
# The Agent is started with OPENINFRA_SECRET_SYNC_ENABLED=true and a 10 s
# interval (the floor). OPENINFRA_AGENT_SECRETS_DIR points at a tmpfs
# directory, so no compose file changes.
#
# Assumption to confirm on the first run: start_chain_mode_agent inherits the
# environment of this script, so the two exports below reach the Agent.
#
# STATUS: NOT RUN. Written from the code (executor mount path, tenantctl flags,
# the shared fixture), checked for syntax only. The first real run is the E2E
# queue's.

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
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/internal/tenantclient/client.go" | grep -oE '[0-9]+')"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/internal/tenantclient/client.go" | grep -oE '[0-9]+')"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain_rpc")"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
if [[ "$chain_spec_version" != "$tenant_spec_version" || "$chain_tx_version" != "$tenant_tx_version" ]]; then
  fail "the chain's runtime version (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version): the delivery runtime (#296 -- schedule_workload's delivery argument + DeliveryLocators) is not deployed to this stack -- rebuild/redeploy the node image from main, and sync tenantctl's constants in lockstep if main renumbered again (internal/tenantclient/client.go)"
fi
log "runtime version gate passed (spec=$chain_spec_version tx=$chain_tx_version -- the delivery runtime)"

export OPENINFRA_SECRET_SYNC_ENABLED=true
export OPENINFRA_SECRET_SYNC_INTERVAL_SECS=10
secrets_dir="/dev/shm/oi-e2e-76-$(uuidgen)"
mkdir -p "$secrets_dir"
chmod 700 "$secrets_dir"
register_cleanup "rm -rf \"$secrets_dir\""
export OPENINFRA_AGENT_SECRETS_DIR="$secrets_dir"

# --- the shared delivery fixture (tests/e2e/lib/delivery_fixture.sh) ----------
. "$repo_root/tests/e2e/lib/delivery_fixture.sh"

# --- the TSI seed (64 bytes, the composite seed file) and the secret values ---
tsi_seed="$test_dir/tsi.seed"
head -c 64 /dev/urandom >"$tsi_seed"
chmod 600 "$tsi_seed"
printf 'value-one' >"$test_dir/db-v1"
printf 'value-two' >"$test_dir/db-v2"
printf 'replayed-value' >"$test_dir/db-replay"

# --- row 1: submit with a secret, deploy, the mount holds v1 -------------------
row1_workload="$(uuidgen)"
row1_out="$test_dir/row1.out"
set +e
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$tenant_seed" \
  --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --image "docker.io/library/busybox:1.36" \
  --workload-id "$row1_workload" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
  --duration-blocks 20000 \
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

wait_until 180 3 "the Agent to deploy the workload with its secret (start.log)" \
  grep -q "pull-path deploy succeeded from a verified tenant-signed spec" "$agent_dir/start.log" \
  || fail "row 1: the Agent never deployed the workload with a secret (see $agent_dir/start.log)"

host_file="$secrets_dir/$row1_workload/db"
wait_until 60 2 "the host secret file to appear" test -f "$host_file" \
  || fail "row 1: no host secret file at $host_file"
[[ "$(cat "$host_file")" == "value-one" ]] || fail "row 1: the host file does not hold v1"
container_value="$(docker exec "openinfra-${row1_workload}" cat /run/openinfra/secrets/db 2>/dev/null || true)"
[[ "$container_value" == "value-one" ]] || fail "row 1: the container does not see v1 at /run/openinfra/secrets/db (got '$container_value')"
log "row 1: the workload runs with secret db=v1, mounted read-only at /run/openinfra/secrets/db"

# --- row 2: rotation to version 2 reaches the host file and the container -----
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
  --not-after 1000000000 \
  || fail "row 2: tenantctl secret-update (version 2) failed"

wait_until 120 3 "the host secret file to hold v2 (the sync pass applies it)" \
  bash -c "[[ \"\$(cat '$host_file')\" == value-two ]]" \
  || fail "row 2: the Agent did not apply version 2 within 120 s (see $agent_dir/start.log)"
container_value="$(docker exec "openinfra-${row1_workload}" cat /run/openinfra/secrets/db 2>/dev/null || true)"
[[ "$container_value" == "value-two" ]] || fail "row 2: the container does not see v2 (got '$container_value')"
log "row 2: version 2 is live in the mount, without a restart"

# --- row 3: a replay of version 2 is refused, the value stays v2 --------------
"$E2E_BIN_DIR/tenantctl" secret-update \
  --wallet "$tenant_seed" \
  --tsi-seed "$tsi_seed" \
  --chain "$chain_rpc" \
  --mailbox "http://127.0.0.1:${mailbox_port}" \
  --lease-id "$row1_lease" \
  --provider "$row1_provider" \
  --secret-name db \
  --value-file "$test_dir/db-replay" \
  --version 2 \
  --not-after 1000000000 \
  || fail "row 3: tenantctl secret-update (replay) could not post the replay"
sleep 30
[[ "$(cat "$host_file")" == "value-two" ]] || fail "row 3: a replayed version 2 changed the host file"
container_value="$(docker exec "openinfra-${row1_workload}" cat /run/openinfra/secrets/db 2>/dev/null || true)"
[[ "$container_value" == "value-two" ]] || fail "row 3: a replay changed the container's value (got '$container_value')"
log "row 3: a replay of version 2 was refused; the value stayed v2"

echo "suite 76 rows 1-3: reported above. Not run in this session."
