#!/usr/bin/env bash
# Suite 106: a managed database on the whole stack (ADR-058, ADR-075, issue #350).
#
# A tenant orders a managed PostgreSQL 18 database. The database block reaches the Agent in the
# tenant's signed spec (pull path). A customer container of the same tenant connects to it by name,
# with the server certificate checked. Every input is created here: wallets, workload ids, leases.
#
# Asserted, in order:
#   1. the order prints the provider notice before anything is paid;
#   2. the lease becomes active, and the customer container connects by name (verify-full);
#   3. a row written before the restarts is read back after a restart of the database container
#      and after a restart of the Agent;
#   4. another tenant cannot connect: its lease lookup refuses the lease, and its container cannot
#      resolve the database's name;
#   5. the lease ends: the database container stops, and its volume is kept with its data;
#   6. the kept volume still holds the data. The erase after 7 days is not waited for here: suite 93
#      row d proves the erase on a real daemon with a deadline already past.
#
# Needs (not run here):
#   - the dev stack (make dev-up), built from this tree, with OPENINFRA_AGENT_MANAGED_DATABASES=1 on
#     the provider's Agent (the throwaway runner only);
#   - MDB_PG18_IMAGE: the pinned PostgreSQL 18 image by digest (it also carries psql);
#   - the disk quota (XFS pquota) prepared as suite 93 does, and CAP_CHOWN on the Agent's test binary.
#
# To confirm on the runner before a first run (not yet checked against a live stack): the lease id
# printed by `tenantctl submit`, and the path of the db-connection secret inside the customer container.
# Fails when the stack is not up (require_stack_up); it does not skip.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# shellcheck source=tests/e2e/lib/managed-db.sh
. "$repo_root/tests/e2e/lib/managed-db.sh"

log() { echo "[106] $*"; }
fail() { echo "[106] FAIL: $*" >&2; exit 1; }

require_stack_up postgres redis blockchain-node control-plane provider-agent
# The pinned PostgreSQL 18 digest, the same one suite 93 uses; MDB_PG18_IMAGE may override it.
MDB_PG18_IMAGE="${MDB_PG18_IMAGE:-postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}"
export MDB_PG18_IMAGE
mdb_require_digest "$MDB_PG18_IMAGE"
# The pinned image is pulled here: the workflow fetches only the compose images as shared images.
docker pull -q "$MDB_PG18_IMAGE" >/dev/null || fail "the pinned PostgreSQL 18 image cannot be pulled"
mailboxes="${E2E_MAILBOX_URL:?set E2E_MAILBOX_URL to a mailbox that the Agent can reach (see the review notes)}"
chain="${E2E_CHAIN:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"

# The binary directory: run.sh sets it only when a suite asks for the shared binaries, and this suite
# builds its own tenantctl, so it makes the directory itself (set -u would stop on it otherwise).
if [[ -z "${E2E_BIN_DIR:-}" ]]; then
  E2E_BIN_DIR="$(mktemp -d)"
  export E2E_BIN_DIR
  register_cleanup "rm -rf \"$E2E_BIN_DIR\""
fi
log "building tenantctl"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf $work"

# Two tenants, each with its own wallet, funded as suite 95 funds its tenant.
new_tenant() {
  local name="$1"
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
  local account
  account="$("$tenantctl" account --wallet "$work/$name.key" 2>/dev/null)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for $name"
  SUBSTRATE_RPC_URL="http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$account:storage-tenant" >"$work/fund-$name.log" 2>&1 || fail "funding $name: $(cat "$work/fund-$name.log")"
  echo "$account"
}
owner_account="$(new_tenant owner)"
other_account="$(new_tenant other)"

workload_id() { uuidgen | tr 'A-Z' 'a-z'; }
db_dir="$work/db-owner"
db_wid="$(workload_id)"

log "1. the order prints the provider notice before anything is paid"
"$tenantctl" database create --dir "$db_dir" --workload-id "$db_wid" \
  --wallet "$work/owner.key" --chain "$chain" --mailboxes "$mailboxes" --image "$MDB_PG18_IMAGE" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 300 >"$work/order.txt" 2>&1 \
  || fail "the order was refused (see $work/order.txt)"
grep -q "a provider takes a managed database only when its database switch is on" "$work/order.txt" \
  || fail "the notice was not printed before the order"
db_lease="$(grep -oE 'lease[ =:]+[0-9]+' "$work/order.txt" | grep -oE '[0-9]+' | head -1)"
[[ -n "$db_lease" ]] || fail "the order does not name its lease (see $work/order.txt)"

log "2. the lease is active; a customer container of the same tenant connects by name, certificate checked"
wait_until 300 5 "the database lease reads as active" bash -c "$tenantctl status --chain $chain --lease-id $db_lease | grep -qE 'state: +Active$' " \
  || fail "the database lease did not become active"
conn="$work/connect.txt"
"$tenantctl" database connect --dir "$db_dir" --lease "$db_lease" --chain "$chain" \
  --account "$owner_account" >"$conn" 2>&1 || fail "the connection string is not readable (see $conn)"
db_address="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$conn" | head -1)"
[[ -n "$db_address" ]] || fail "no private address printed (see $conn)"
customer_wid="$(workload_id)"
"$tenantctl" submit --wallet "$work/owner.key" --chain "$chain" --mailboxes "$mailboxes" --image "$MDB_PG18_IMAGE" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 300 \
  --workload-id "$customer_wid" --database-connect-dir "$db_dir" --database-connect-address "$db_address" \
  >"$work/customer.txt" 2>&1 || fail "the customer container was refused (see $work/customer.txt)"
wait_until 300 5 "the customer container is running" bash -c "docker ps -q --filter label=openinfra.workload_id=$customer_wid | grep -q ." \
  || fail "the customer container is not running"
customer="$(docker ps -q --filter "label=openinfra.workload_id=$customer_wid" | head -1)"
# The connection string is read from the container's secret, and the server certificate is checked.
docker exec "$customer" sh -c 'PGPASSWORD="$(cat /run/openinfra/secrets/db-password)" psql "$(cat /run/openinfra/secrets/db-connection)" -Atc "select 1"' \
  | grep -qx 1 || fail "the customer container cannot connect by name with the certificate checked"

log "3. the Agent restarts while its light client cannot reach the chain: the existing database starts again by itself once the chain is synced"
# The Compose Agent reads the chain through the light client (source: light_client). Security (DP131): when the chain is
# not synced at the Agent's start, the existing database must not stay stopped for good. So the chain node stops before
# the Agent restarts, and comes back after it. No further restart of the database or the Agent is done here.
docker exec "$customer" sh -c 'PGPASSWORD="$(cat /run/openinfra/secrets/db-password)" psql "$(cat /run/openinfra/secrets/db-connection)" -qc "create table t(v int); insert into t values (42)"' \
  || fail "could not write the row"
db_container="$(docker ps -q --filter "label=openinfra.database-name=$db_wid" | head -1)"
chain_node="$(service_container_id blockchain-node)"
[[ -n "$chain_node" ]] || fail "the chain node is not running"
register_cleanup "docker start $chain_node >/dev/null 2>&1 || true"
docker stop "$chain_node" >/dev/null || fail "could not stop the chain node"
docker stop "$db_container" >/dev/null || fail "could not stop the database container"
docker restart "$(service_container_id provider-agent)" >/dev/null || fail "could not restart the Agent"
sleep 60
docker start "$chain_node" >/dev/null || fail "could not start the chain node"
rpc_port="$(e2e_port BLOCKCHAIN_RPC_PORT 9944)"
wait_until 300 5 "the chain node reports it is synced again" bash -c "curl -sf -H 'content-type: application/json' --data '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"system_health\",\"params\":[]}' http://127.0.0.1:$rpc_port/ | grep -q '\"isSyncing\":false'" \
  || fail "the chain node did not sync again"
wait_until 300 5 "the existing database serves its row again" bash -c "docker exec $customer sh -c 'PGPASSWORD=\"\$(cat /run/openinfra/secrets/db-password)\" psql \"\$(cat /run/openinfra/secrets/db-connection)\" -Atc \"select v from t\"' | grep -qx 42" \
  || fail "the existing database did not start again by itself once the chain was synced"

log "4. another tenant cannot reach the database: its lease lookup refuses it, and its name does not resolve"
if "$tenantctl" database connect --dir "$db_dir" --lease "$db_lease" --chain "$chain" \
  --account "$other_account" >"$work/other.txt" 2>&1; then
  fail "another tenant read the database's connection (see $work/other.txt)"
fi
grep -q "is not this account's" "$work/other.txt" \
  || fail "the other tenant was refused for another reason (see $work/other.txt)"
other_wid="$(workload_id)"
"$tenantctl" submit --wallet "$work/other.key" --chain "$chain" --mailboxes "$mailboxes" --image "$MDB_PG18_IMAGE" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 300 \
  --workload-id "$other_wid" >"$work/other-submit.txt" 2>&1 || fail "the other tenant's container was refused"
wait_until 300 5 "the other tenant container is running" bash -c "docker ps -q --filter label=openinfra.workload_id=$other_wid | grep -q ." \
  || fail "the other tenant's container is not running"
other_container="$(docker ps -q --filter label=openinfra.workload_id=$other_wid | head -1)"
docker exec "$customer" getent hosts "$db_wid.pgdb.openinfra.internal" >/dev/null \
  || fail "the owner's container does not resolve the database's name (positive control)"
if docker exec "$other_container" getent hosts "$db_wid.pgdb.openinfra.internal" >/dev/null 2>&1; then
  fail "another tenant's container resolves the database's name"
fi

log "5. the switch is turned off while the database lease runs: the database keeps serving, a new one is refused"
# Restores the Agent with the switch as the workflow set it, on every exit after this point.
register_cleanup "${compose[*]} up -d --no-deps --force-recreate provider-agent >/dev/null 2>&1 || true"
# Turned off for the Agent only, through the Compose environment (deployments/docker-compose.yml passes it).
OPENINFRA_AGENT_MANAGED_DATABASES=0 "${compose[@]}" up -d --no-deps --force-recreate provider-agent >/dev/null 2>&1 \
  || fail "could not restart the Agent with the switch off"
agent_id="$(service_container_id provider-agent)"
[[ -n "$agent_id" ]] || fail "the Agent container is not running after the restart"
# Proof that the switch is really off in the restarted process, not only that a variable was set for it.
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$agent_id" | grep -qx "OPENINFRA_AGENT_MANAGED_DATABASES=0" \
  || fail "the restarted Agent does not carry the switch off in its environment"
wait_until 180 5 "the database serves its row with the switch off" bash -c "docker exec $customer sh -c 'PGPASSWORD=\"\$(cat /run/openinfra/secrets/db-password)\" psql \"\$(cat /run/openinfra/secrets/db-connection)\" -Atc \"select v from t\"' | grep -qx 42" \
  || fail "the database does not serve the row with the switch off"
new_dir="$work/db-new"
third_wid="$(workload_id)"
"$tenantctl" database create --dir "$new_dir" --workload-id "$third_wid" --wallet "$work/owner.key" \
  --chain "$chain" --mailboxes "$mailboxes" --image "$MDB_PG18_IMAGE" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 300 \
  >"$work/off-create.txt" 2>&1 || fail "the order was refused before the switch check (see $work/off-create.txt)"
# The refusal has its own reason in the Agent's log: the switch is off, not a quota or a lease problem.
wait_until 180 5 "the Agent refuses the new database by the switch" bash -c "docker logs $agent_id 2>&1 | grep -q 'the database path is not enabled on this Agent'" \
  || fail "the Agent did not refuse the new database by its switch"
if docker ps -q --filter "label=openinfra.database-name=$third_wid" | grep -q .; then
  fail "a new database started with the switch off"
fi
docker ps -q --filter "label=openinfra.database-name=$db_wid" | grep -q . \
  || fail "the existing database is not running with the switch off"

log "6. the lease ends: the database container stops, and its volume is kept"
db_container="$(docker ps -q --filter "label=openinfra.database-name=$db_wid" | head -1)"
[[ -n "$db_container" ]] || fail "the database container of this lease is not found"
volume="$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}' "$db_container" | head -1)"
[[ -n "$volume" ]] || fail "the database container has no volume"
"$tenantctl" stop --wallet "$work/owner.key" --chain "$chain" --lease-id "$db_lease" >"$work/stop.txt" 2>&1 \
  || fail "the stop was refused (see $work/stop.txt)"
wait_until 180 5 "the database container has stopped" bash -c "! docker ps -q --filter label=openinfra.database-name=$db_wid | grep -q ." \
  || fail "the database container is still running after its lease ended"
docker volume inspect "$volume" >/dev/null 2>&1 || fail "the kept volume is gone before its 7 days"

log "7. the kept volume still holds the data"
docker run --rm -v "$volume:/data:ro" --entrypoint sh "$MDB_PG18_IMAGE" -c 'test -f /data/18/docker/PG_VERSION' \
  || fail "the kept volume has no data"

log "PASS"
