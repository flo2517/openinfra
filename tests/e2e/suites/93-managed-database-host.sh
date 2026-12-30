#!/usr/bin/env bash
# Suite 93: managed database, host level (ADR-058, issue #350).
#
# This suite does NOT go through the control plane. It drives the Docker host and
# the Agent's own test binaries directly, so it proves the container path (quota,
# tenant network, real image, backup, restore, removal) without the stack. The
# stack version comes later, once the database block reaches the Agent by delivery
# (serverless thread), and it can reuse tests/e2e/lib/managed-db.sh.
#
# Needs: a runner with sudo (it mounts an XFS image as Docker's data root), the
# pinned PostgreSQL 18 image by digest in MDB_PG18_IMAGE, and the TLS check script
# tests/e2e/checks/pg18-hybrid-check-v2.sh.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=tests/e2e/lib/managed-db.sh
. "$repo_root/tests/e2e/lib/managed-db.sh"
# shellcheck source=tests/e2e/lib/quota-docker.sh
. "$repo_root/tests/e2e/lib/quota-docker.sh"

# The pinned PostgreSQL 18 digest (the same one the real-image check uses); MDB_PG18_IMAGE may override it.
MDB_PG18_IMAGE="${MDB_PG18_IMAGE:-postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}"
export MDB_PG18_IMAGE
mdb_require_digest "$MDB_PG18_IMAGE"
work="$(mktemp -d)"
net="mdb93-tenant"
vol_backup="mdb93-backup"
vol_restore="mdb93-restore-data"
cleanup() {
  docker rm -f mdb93-pg mdb93-restore mdb93-quota >/dev/null 2>&1 || true
  docker volume rm "$vol_backup" "$vol_restore" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap 'cleanup; mdb_quota_docker_stop' EXIT

log() { echo "[93] $*"; }
fail() { echo "[93] FAIL: $*" >&2; exit 1; }

# The quota step needs XFS with pquota under a separate daemon. If the disk cannot be prepared the suite
# fails here, with the reason; it never goes on with the quota step skipped.
mdb_quota_docker_start || fail "the quota disk cannot be prepared on this runner (see above)"

log "1. Enforced quota on the pinned image: writing past the limit must fail"
docker pull "$MDB_PG18_IMAGE" >/dev/null
# The busybox that the five-state row runs (the pinned probe image; single mode does not fetch shared images).
busybox_digest="$(sed -n 's/.*busybox[@]sha256[:]\([0-9a-f]\{64\}\).*/\1/p' "$repo_root/provider-agent/crates/agent-core/src/lib.rs" | head -n 1)"
[[ ${#busybox_digest} -eq 64 ]] || fail "the busybox digest is not in agent-core"
docker pull -q "busybox@sha256:$busybox_digest" >/dev/null || fail "the busybox image for the five-state row cannot be pulled"
mdb_expect_quota_enforced "$MDB_PG18_IMAGE" 512m "mdb93-quota" || fail "write past quota succeeded"

log "2. Hybrid TLS group on the PostgreSQL 18 server (plain X25519 refused)"
bash "$repo_root/tests/e2e/checks/pg18-hybrid-check-v2.sh" "$MDB_PG18_IMAGE" || fail "hybrid TLS check"

log "3. Placement refusals, then the real create, attach and remove path"
cargo_log_dir="${E2E_LOG_DIR:-${RUNNER_TEMP:-/tmp}/e2e-logs}/93-managed-database-host"
mkdir -p "$cargo_log_dir"
(cd "$repo_root/provider-agent" && cargo test --workspace -- placement refused) >"$cargo_log_dir/cargo-placement.log" 2>&1 || fail "placement refusals (see cargo-placement.log)"
# The real path hands the database's server key to the image's user (chown), which needs CAP_CHOWN. The
# documented Agent install does not have it (deployments/provider-agent.md), and the Agent refuses a
# managed database at start without it (agent-cli missing_chown_right). This runner is throwaway: only
# the agent-pgdb test binary gets CAP_CHOWN, as a file capability, and nothing else does.
pgdb_bin="$(cd "$repo_root/provider-agent" && cargo test -p agent-pgdb --lib --no-run --message-format=json 2>/dev/null \
  | python3 -c 'import json,sys
for line in sys.stdin:
    try: m = json.loads(line)
    except ValueError: continue
    if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
        print(m["executable"]); break')"
[ -n "$pgdb_bin" ] && [ -x "$pgdb_bin" ] || fail "agent-pgdb test binary not found"
sudo setcap cap_chown+ep "$pgdb_bin" || fail "could not give the test binary CAP_CHOWN"
echo "[93] real path: uid $(id -u), capabilities of the test binary: $(getcap "$pgdb_bin" 2>&1)"
# Each real-daemon row runs alone (one thread), and every row runs even when an earlier one fails, so one run
# shows all of them. A failed row prints its own last lines: the server's state and masked log lines are in them.
real_rows="tests::real_path_create_attach_remove
tests::caller_tests::real_path_restart_runs_without_root_and_without_a_capability
tests::caller_tests::real_path_hard_stop_during_setup_is_set_up_again
tests::real_path_name_reaches_the_database_only_from_its_own_tenant
tests::real_path_erase_with_a_leftover_stopped_container
tests::real_path_erase_refuses_while_a_container_runs_on_the_volume"
real_failed=""
while read -r row; do
  real_log="$(mktemp)"
  # Exit 0 is not enough: with --exact a name that matches nothing exits 0 and runs zero tests.
  if (cd "$repo_root/provider-agent" && OPENINFRA_PGDB_TEST_IMAGE="$MDB_PG18_IMAGE" \
    "$pgdb_bin" --ignored --exact --test-threads=1 "$row") >"$real_log" 2>&1 \
    && grep -q "^test result: ok. 1 passed" "$real_log"; then
    echo "[93] row ok: $row"
  else
    # The test's own output, last lines only; the test prints secret values as <redacted>.
    echo "[93] row FAILED: $row" >&2
    tail -n 60 "$real_log" >&2
    real_failed="$real_failed $row"
  fi
  rm -f "$real_log"
done <<<"$real_rows"
# DP21 states (agent-executor, a real daemon): created, running, paused, restarting and exited keep
# the volume of a database and of a customer. It lives in the executor crate, so it is run here,
# and it must run exactly one passing test.
dp21_out="$(cd "$repo_root/provider-agent" && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/provider-agent/target}" \
  cargo test -p agent-executor --lib tenant_network_conflict_tests::dp21_every_container_state_that_may_run_keeps_the_volume -- --ignored --exact 2>&1)" || dp21_failed=1
if [[ -z "${dp21_failed:-}" ]] && grep -q "^test result: ok. 1 passed" <<<"$dp21_out"; then
  echo "[93] row ok: dp21 states (executor)"
else
  echo "[93] row FAILED: dp21 states (executor): it did not run exactly one passing test" >&2
  tail -n 60 <<<"$dp21_out" >&2
  real_failed="$real_failed dp21-states"
fi
# DP130 (a plain unit test, not a daemon row): a failed database keeps its volume while its lease runs. It must
# run, so the block fails when no test matched (a filter that matches nothing would pass silently).
dp130_out="$(cd "$repo_root/provider-agent" && CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/provider-agent/target}" \
  cargo test -p agent-pgdb --lib tests::caller_tests::dp130_a_failed_database_keeps_its_volume_while_its_lease_runs -- --exact 2>&1)" || dp130_failed=1
if [[ -z "${dp130_failed:-}" ]] && grep -q "1 passed" <<<"$dp130_out"; then
  echo "[93] row ok: dp130 (unit)"
else
  echo "[93] row FAILED: dp130 (unit): it did not run exactly one passing test" >&2
  tail -n 40 <<<"$dp130_out" >&2
  real_failed="$real_failed dp130"
fi
# Every row has run by now: the verdict comes last, so one failed row does not hide the others.
[ -z "$real_failed" ] || fail "real path rows failed:$real_failed"

log "4. Source database on the tenant network, then a consistent base backup"
docker network create "$net" >/dev/null
(umask 077 && printf '%s' "superuser-secret" >"$work/pw")
docker run -d --name mdb93-pg --network "$net" -e POSTGRES_PASSWORD_FILE=/run/pw \
  -v "$work/pw:/run/pw:ro" "$MDB_PG18_IMAGE" >/dev/null
for _ in $(seq 60); do docker exec mdb93-pg pg_isready -q && break; sleep 1; done
docker exec mdb93-pg psql -U postgres -q -c "create table t(v int); insert into t values (42);"
docker exec mdb93-pg psql -U postgres -q -c "create role backup_job replication login password 'job-secret';"
docker exec mdb93-pg sh -c "echo 'host replication backup_job all scram-sha-256' >> \"\$PGDATA/pg_hba.conf\" && psql -U postgres -qc 'select pg_reload_conf();'"
docker volume create "$vol_backup" >/dev/null
docker run --rm --network "$net" -e PGPASSWORD=job-secret -v "$vol_backup:/backup" "$MDB_PG18_IMAGE" \
  pg_basebackup -h mdb93-pg -p 5432 -U backup_job -D /backup -X stream -c fast -w
docker exec mdb93-pg psql -U postgres -q -c "drop role backup_job;"
docker exec mdb93-pg psql -U postgres -qtAc "select v from t" | grep -qx 42 || fail "source row missing"

log "5. Restore into a fresh data volume, start it, read the row back"
docker volume create "$vol_restore" >/dev/null
# The PostgreSQL 18 image keeps its data one level under the mount point (PGDATA is
# /var/lib/postgresql/18/docker), so the volume is mounted at /var/lib/postgresql, as the Agent does.
docker run --rm -v "$vol_backup:/src" -v "$vol_restore:/var/lib/postgresql" "$MDB_PG18_IMAGE" \
  sh -c 'mkdir -p /var/lib/postgresql/18/docker && cp -a /src/. /var/lib/postgresql/18/docker/ && chmod 0700 /var/lib/postgresql/18/docker'
docker run -d --name mdb93-restore --network none -v "$vol_restore:/var/lib/postgresql" \
  "$MDB_PG18_IMAGE" >/dev/null
for _ in $(seq 60); do docker exec mdb93-restore pg_isready -q 2>/dev/null && break; sleep 1; done
restored="$(docker exec mdb93-restore psql -U postgres -qtAc "select v from t" 2>/dev/null || true)"
if [ "$restored" != "42" ]; then
  # The restored container's own output says why it did not start: print its tail, not secrets.
  echo "[93] restored container state: $(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' mdb93-restore 2>/dev/null)" >&2
  docker logs --tail 40 mdb93-restore 2>&1 | tail -n 40 >&2 || true
  fail "restored row is '$restored', expected 42"
fi

# Liveness only: the restored database comes back on the same volume after a clean restart and after a kill.
# The row is not read here. A customer's connection path is not decided yet (ADR-058 section 3), and the suite
# must not read the database password from the Agent; the row checks wait for that design.
log "6a. Restart keeps the same volume and the database comes back"
docker restart mdb93-restore >/dev/null
for _ in $(seq 60); do docker exec mdb93-restore pg_isready -q 2>/dev/null && break; sleep 1; done
docker exec mdb93-restore pg_isready -q || fail "database did not come back after a restart"
docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' mdb93-restore | grep -qw "$vol_restore" \
  || fail "the restarted container does not mount the same volume"

log "6b. A kill (SIGKILL) and a start keep the same volume and the database comes back"
docker kill -s KILL mdb93-restore >/dev/null
docker start mdb93-restore >/dev/null
for _ in $(seq 60); do docker exec mdb93-restore pg_isready -q 2>/dev/null && break; sleep 1; done
docker exec mdb93-restore pg_isready -q || fail "database did not come back after a kill"
docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' mdb93-restore | grep -qw "$vol_restore" \
  || fail "the container after a kill does not mount the same volume"

log "6. Removal leaves no container, volume or tenant network behind"
docker rm -f mdb93-pg mdb93-restore >/dev/null
docker volume rm "$vol_backup" "$vol_restore" >/dev/null
docker network rm "$net" >/dev/null
! docker inspect mdb93-pg >/dev/null 2>&1 || fail "source container still present"

log "PASS: quota, hybrid TLS, placement, real path, backup, restore and removal."
