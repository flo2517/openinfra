#!/usr/bin/env bash
# Suite 107: a tenant's logs on the running stack (ADR-053 Amendment 4, ADR-068 Amendment 2, #343).
#
# Setup: three storage nodes (joined Agents with their storage node on, as in suite 95) and a mailbox of the
# suite's own. A tenant with a storage client key and a wallet, funded as in suite 104.
#
# Every row runs and prints its own result. A failed row does not stop the rows that do not depend on it;
# a row that needs another row's output reports that it has none.
#
#   row 1  a workload that logs: `tenantctl submit --logs` places the workload, then puts a write grant for its
#          log objects on the storage nodes through the mailbox, and saves the grant copy and the lease record.
#   row 2  reading its logs: `tenantctl logs --lease N` reads the lease's logs and exits 0. Needs row 1.
#   row 3  one storage node down: NOT WRITTEN YET, fails on purpose.
#   row 4  Agent restart while a container writes: NOT WRITTEN YET, fails on purpose.
#   row 5  provider rotates its key while the tenant has logs (last): NOT WRITTEN YET, fails on purpose.
#
# The development switch OPENINFRA_TENANT_LOGS_ENABLED=true is set for row 1's submit command only.
#
# Precondition: the full Compose stack is up (`make dev-up`), with the Agent in pull mode. Not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"

# --- the tenant's keys --------------------------------------------------------
# A storage client key (also the log key of the grant) and a wallet that pays.
(umask 077 && head -c 32 /dev/urandom >"$test_dir/storage.key")
tenant_key="$("$tenantctl" object key --key "$test_dir/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
grant_key_id="$("$tenantctl" object grant-key --key "$test_dir/storage.key")"
[[ "$grant_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no grant key id"
"$tenantctl" secrets init --root "$test_dir/root.seed" >/dev/null
(umask 077 && head -c 32 /dev/urandom >"$test_dir/wallet.key")
tenant="$("$tenantctl" account --wallet "$test_dir/wallet.key" 2>/dev/null)"
[[ "$tenant" =~ ^[0-9a-f]{64}$ ]] || fail "no wallet account"
SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant:suite107-tenant" \
  >"$test_dir/fund.log" 2>&1 || fail "funding the tenant: $(cat "$test_dir/fund.log")"

# --- the mailbox the grant is put to, and the storage nodes read from -----------
mailbox=http://127.0.0.1:50195
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen 127.0.0.1:50195 --storage-records \
  --endpoint-warmup 0 >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
export AGENT_ENDPOINT_MAILBOXES="$mailbox" AGENT_ALLOW_HTTP_MAILBOXES=true

# --- three storage nodes (the same setup as suite 95) ----------------------------
nodes=()
for i in 1 2 3; do
  cat >"$test_dir/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50180 + i))
  advertised_address: 127.0.0.1:$((50180 + i))
  allow_private_address: true
  write_grants: true
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
      grant_key_id: "$grant_key_id"
YAML
  provider_id="$(E2E_AGENT_CHAIN_MODE=verify start_provider_agent "$test_dir/node-$i" "$((50183 + i))" "$test_dir/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$test_dir/node-$i" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  nodes+=("$account@127.0.0.1:$((50180 + i))")
done
log "three storage nodes are ACTIVE: $(IFS=,; echo "${nodes[*]}")"

# The image of the workload: the same pinned pause image as suite 104.
docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"

# --- rows ------------------------------------------------------------------------
passed=()
failed=()
row() {
  # row <name> <function> -- runs one row in its own subshell and records its result. Never exits.
  local name="$1" fn="$2"
  if ( "$fn" ); then
    passed+=("$name")
    log "Row $name PASSED"
  else
    failed+=("$name")
    log "Row $name FAILED"
  fi
}

row1_submit_with_logs() {
  # `tenantctl submit --logs` with the switch on for this command only. Its lease number is saved for row 2.
  local dir="$test_dir/row1" workload_id salt out lease copy
  mkdir -p "$dir"
  workload_id="$(cat /proc/sys/kernel/random/uuid)"
  salt="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  out="$dir/submit.out"
  copy="$dir/logs-grant.json"
  (
    cd "$dir"
    OPENINFRA_TENANT_LOGS_ENABLED=true "$tenantctl" submit --wallet "$test_dir/wallet.key" --chain "$chain" \
      --mailboxes "$mailbox" --image "$image" --workload-id "$workload_id" --salt-hex "$salt" \
      --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --duration-blocks 300 --wait-secs 120 \
      --logs --log-key "$test_dir/storage.key" --log-day-bytes 1000000 --log-total-bytes 10000000 \
      --log-copy "$copy" --allow-http-mailboxes >"$out" 2>&1
  ) || { cat "$out" >&2; log "row 1: submit --logs exited non-zero"; return 1; }
  lease="$(sed -n 's/^lease: *//p' "$out" | head -n 1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; log "row 1: no lease in the output"; return 1; }
  [[ -s "$copy" ]] || { log "row 1: the grant copy was not saved at $copy"; return 1; }
  [[ -s "$dir/logs-record-$workload_id.json" ]] || { log "row 1: the lease record was not saved"; return 1; }
  echo "$lease" >"$test_dir/row1.lease"
  log "row 1: lease $lease placed, grant copy and lease record saved"
}

row2_read_logs() {
  # Needs row 1's lease. Reads it with the reader; a read that is not complete exits 0 unless --strict.
  local lease
  lease="$(cat "$test_dir/row1.lease" 2>/dev/null)" || { log "row 2: no lease from row 1"; return 1; }
  tenantctl logs --lease "$lease" --record "$test_dir/row1/logs-record-"*.json --chain "$chain" \
    --index "$test_dir/index.json" --root "$test_dir/root.seed" --key "$test_dir/wallet.key" \
    --statement "$test_dir/statement" --pin "$test_dir/pin" --observation-keystore "$test_dir/observation.key" \
    >"$test_dir/row2.out" 2>&1 || { cat "$test_dir/row2.out" >&2; return 1; }
  grep -q "stdout" "$test_dir/row2.out"
}

row3_storage_node_down() {
  log "row 3: not written yet"
  return 1
}

row4_agent_restart() {
  log "row 4: not written yet"
  return 1
}

row5_key_rotation() {
  log "row 5: not written yet"
  return 1
}

row "row 1" row1_submit_with_logs
row "row 2" row2_read_logs
row "row 3" row3_storage_node_down
row "row 4" row4_agent_restart
row "row 5" row5_key_rotation

log "passed: ${passed[*]:-none}"
log "failed: ${failed[*]:-none}"
if (( ${#failed[@]} > 0 )); then
  fail "suite 107: rows failed: ${failed[*]}"
fi
log "Suite 107 passed every row"
