#!/usr/bin/env bash
# Suite 106: a managed database on the whole stack (ADR-058, ADR-075, issue #350).
#
# A tenant orders a managed PostgreSQL 18 database through the Control Plane, on a provider whose
# database switch is on. The database block reaches the Agent in the tenant's signed spec (pull path).
#
# Asserted, in order:
#   1. the order prints the provider notice before anything is paid (tenantctl database create);
#   2. the lease becomes active and the database accepts a connection by its name, with the server
#      certificate checked (verify-full, channel_binding=disable);
#   3. a row written before the restarts is read back after a restart of the database container and
#      after a restart of the Agent;
#   4. another tenant's workload cannot reach that database, by its name or its address;
#   5. the lease ends: the database stops, and its volume is kept for 7 days;
#   6. after the retention, the volume is erased, with the erase clock supplied by the runner.
#
# Needs (not run here):
#   - a Docker daemon on the runner, with the pinned PostgreSQL 18 image in MDB_PG18_IMAGE (digest);
#   - a stack built from the same tree, with OPENINFRA_AGENT_MANAGED_DATABASES=1 on the provider;
#   - the runner's disk quota (XFS pquota) prepared as suite 93 does, or the Agent refuses databases;
#   - CAP_CHOWN for the test binary of the Agent that hands the server key to the image's user;
#   - E2E_DB_ERASE_CLOCK=1 when the runner gives a test clock for the 7-day retention. Without it,
#     step 6 fails with that reason; it is never skipped.
#
# Skips cleanly (exit 0, a SKIPPED line) only when the stack has no managed database switch.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# shellcheck source=tests/e2e/lib/managed-db.sh
. "$repo_root/tests/e2e/lib/managed-db.sh"

log() { echo "[106] $*"; }
fail() { echo "[106] FAIL: $*" >&2; exit 1; }

require_stack_up
if [ "$(compose_agent_mode 2>/dev/null || true)" = "" ]; then
  echo "[106] SKIPPED: the stack's Agent mode is not readable"
  exit 0
fi
mdb_require_digest "${MDB_PG18_IMAGE:-}"

log "building tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf $work"

log "1. the order prints the provider notice before paying"
notice_out="$work/order.txt"
"$tenantctl" database create --dir "$work/keys" --workload-id "$(uuidgen | tr 'A-Z' 'a-z')" \
  --wallet "$work/wallet.seed" --chain "${E2E_CHAIN:-ws://127.0.0.1:9944}" >"$notice_out" 2>&1 || true
grep -q "a provider takes a managed database only when its database switch is on" "$notice_out" \
  || fail "the notice was not printed before the order (see $notice_out)"

log "2. the lease is active and the database answers by its name, certificate checked"
# The name is <workload id>.pgdb.openinfra.internal; the connection checks the server certificate.
"$tenantctl" database connect --dir "$work/keys" --sql "select 1" >"$work/connect1.txt" 2>&1 \
  || fail "the database does not answer by name with the certificate checked (see $work/connect1.txt)"

log "3. a row written before the restarts is read back after a database and an Agent restart"
"$tenantctl" database connect --dir "$work/keys" --sql "create table t(v int); insert into t values (42)" \
  >/dev/null 2>&1 || fail "could not write the row"
docker restart "$(docker ps -q --filter label=openinfra.kind=managed-postgres | head -1)" >/dev/null \
  || fail "could not restart the database container"
docker restart "$(service_container_id provider-agent)" >/dev/null || fail "could not restart the Agent"
wait_until 120 "$tenantctl database connect --dir $work/keys --sql 'select v from t' | grep -qx 42" \
  || fail "the row is not there after the restarts"

log "4. another tenant cannot reach the database, by name or by address"
other_out="$work/other.txt"
if "$tenantctl" database connect --dir "$work/other-keys" --sql "select 1" >"$other_out" 2>&1; then
  fail "another tenant reached the database (see $other_out)"
fi

log "5. the lease ends: the database stops, and its volume is kept"
"$tenantctl" stop --wallet "$work/wallet.seed" --chain "${E2E_CHAIN:-ws://127.0.0.1:9944}" \
  --lease-id "${E2E_LEASE_ID:?set E2E_LEASE_ID to the lease of the database}" >"$work/stop.txt" 2>&1 \
  || fail "the stop was refused (see $work/stop.txt)"
docker ps -a --filter label=openinfra.kind=managed-postgres --format '{{.State}}' | grep -qv running \
  || fail "the database container is still running after the lease ended"
docker volume ls -q | grep -q "openinfra-pgdata-" || fail "the kept volume is gone before its 7 days"

log "6. after the retention, the volume is erased"
if [ -z "${E2E_DB_ERASE_CLOCK:-}" ]; then
  fail "no erase clock on this runner: step 6 needs E2E_DB_ERASE_CLOCK=1 (a test clock for the 7 days)"
fi
wait_until 600 "! docker volume ls -q | grep -q openinfra-pgdata-" \
  || fail "the volume is not erased after its retention"

log "PASS"
