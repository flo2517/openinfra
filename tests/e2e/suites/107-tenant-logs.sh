#!/usr/bin/env bash
# Suite 107: a tenant's logs on the running stack (ADR-053 Amendment 4, ADR-068 Amendment 2, #343).
#
# The rows are reported one by one, as the other suites do. A row that is not built yet fails; it never passes.
#
#   row 1  a workload that logs: `tenantctl submit --logs` puts a write grant at submit, after the lease exists, by
#          the lease's mailbox. NOT BUILT YET (the grant at submit is in review): this row fails on purpose.
#   row 2  reading its logs: `tenantctl logs --lease N` lists every node the record names, reads each name, checks
#          the batches and heads, and exits 0 with the lines of the container. Needs row 1.
#   row 3  one storage node down: with one of two storage nodes stopped, the reader still lists the other, names
#          the stopped node as unanswered, and exits 6 under --strict. Needs two storage nodes configured on the
#          provider Agent, which the stack does not run yet (no storage service in deployments/docker-compose.yml).
#   row 4  Agent restart while a container writes: the Agent is restarted, the container keeps writing, and the
#          reader shows no false loss across the restart. NOT WRITTEN YET: fails on purpose.
#   row 5  provider rotates its key while the tenant has logs (last): the tenant reads before and after the rotation
#          and gets no false alert. NOT WRITTEN YET: fails on purpose.
#
# Precondition: the full Compose stack is up (`make dev-up`), with the Agent in pull mode.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

passed=()
row() {
  # row <name> <function> -- runs one row and records whether it passed.
  local name="$1" fn="$2"
  if ( "$fn" ); then
    passed+=("$name")
    log "Row $name passed"
  else
    log "Row $name FAILED"
    printf '%s\n' "${passed[@]:-none}" >&2
    fail "row $name did not pass"
  fi
}

row1_submit_with_logs() {
  # Placeholder: `tenantctl submit --logs` is not built yet. The grant at submit is a second PR after the
  # reader's checks; until it merges this row must fail, not pass.
  log "row 1: tenantctl submit --logs is not built yet"
  return 1
}

row2_read_logs() {
  # Needs row 1's lease and record. Reads them with the reader, and requires the exit code 0 of a read that is
  # not complete unless --strict is given (only then is a missing piece exit 6).
  [[ -n "${E2E_LOG_LEASE:-}" ]] || { log "row 2: no lease from row 1"; return 1; }
  tenantctl logs --lease "$E2E_LOG_LEASE" --record "$test_dir/record.json" --chain "$E2E_CHAIN_RPC" \
    --index "$test_dir/index.json" --root "$test_dir/root" --key "$test_dir/wallet.seed" \
    --statement "$test_dir/statement" --pin "$test_dir/pin" --observation-keystore "$test_dir/observation.key" \
    >"$test_dir/row2.out" 2>&1 || return 1
  grep -q "stdout" "$test_dir/row2.out"
}

row3_storage_node_down() {
  # Needs two storage nodes on the provider Agent. The stack runs none yet: this row fails until it does.
  log "row 3: two storage nodes are not configured on the stack"
  return 1
}

row4_agent_restart() {
  # NOT WRITTEN YET: the restart and the reading across it are to come. Fails on purpose.
  log "row 4: the Agent restart row is not written yet"
  return 1
}

row5_key_rotation() {
  # NOT WRITTEN YET: the key rotation row is last. Fails on purpose.
  log "row 5: the key rotation row is not written yet"
  return 1
}

row 1 row1_submit_with_logs
row 2 row2_read_logs
row 3 row3_storage_node_down
row 4 row4_agent_restart
row 5 row5_key_rotation
log "Suite 107 passed every row"
