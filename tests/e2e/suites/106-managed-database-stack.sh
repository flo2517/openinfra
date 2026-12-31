#!/usr/bin/env bash
# Suite 106: a managed database on one provider (ADR-058, ADR-075, issue #350).
#
# A tenant orders a managed PostgreSQL 18 database. A host pull-mode Agent, in its own zone, runs the
# database with the switch on, on a disk with an enforced project quota (XFS pquota, a separate Docker
# daemon as suite 93 does), with tenant networks on. A customer container of the same tenant runs on the
# same tenant network and reaches the database by its name, checking the server certificate.
#
# Asserted, in order:
#   1. the order prints the provider notice before anything is paid;
#   2. the lease becomes active, and the customer container logs in by name (verify-full), writes a row
#      and reads it back;
#   3. the row survives a restart of the database container and of the Agent;
#   3b. the same string still connects after the database came back at another address;
#   4. another tenant's container cannot resolve the database's name, nor open its port by address;
#   5. the switch is turned off on the Agent: the database keeps serving, and a new database is refused
#      for that reason (its lease stays not active, and no container or volume is made for it);
#   5b. the database's record cannot be removed while its lease is open;
#   6. the lease ends: the database container stops, and its volume is kept with its data;
#   7. the kept volume still holds the data;
#   8. the record is removed and its deposit comes back; 9. a removed directory takes no new order.
#
# Needs: the dev stack (make dev-up) for the chain and the Control Plane, sudo for the XFS quota disk,
# MDB_PG18_IMAGE (the pinned PostgreSQL 18 image by digest; it also carries psql), and the registry on
# 127.0.0.1:5106 for the customer image (built here from the pinned PostgreSQL image, as suite 98 does).
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# shellcheck source=tests/e2e/lib/managed-db.sh
. "$repo_root/tests/e2e/lib/managed-db.sh"
# shellcheck source=tests/e2e/lib/quota-docker.sh
. "$repo_root/tests/e2e/lib/quota-docker.sh"

log() { echo "[106] $*" >&2; }
fail() {
  echo "[106] FAIL: $*" >&2
  # Diagnostics for the job log: the host Agent's last lines (secret-like lines removed), and each lease's state,
  # escrow and the database's epoch record. Nothing here prints a secret.
  echo "[106] last 200 lines of the host Agent's log (${agent_dir:-unset}/start.log):" >&2
  if [[ -n "${agent_dir:-}" && -f "$agent_dir/start.log" ]]; then
    tail -n 200 "$agent_dir/start.log" | grep -viE 'secret|password|seed|private|token|suri' >&2 || true
  else
    echo "[106] no Agent log at that path" >&2
  fi
  if [[ -n "${agent_dir:-}" && -f "$agent_dir/start.log" ]]; then
    echo "[106] every database line of the host Agent's log (whole file):" >&2
    grep -iE 'database|pgdb|spec delivery refusal|refus' "$agent_dir/start.log" \
      | grep -viE 'secret|password|seed|private|token|suri|allow_non_public|scan cycle complete' | tail -n 150 >&2 || true
  fi
  echo "[106] docker ps -a (database and customer containers):" >&2
  docker ps -a --filter "label=openinfra.database-name" --filter "label=openinfra.workload_id" 2>/dev/null | tail -n 20 >&2 || true
  if [[ -n "${db_wid:-}" ]]; then
    local dbc
    dbc="$(docker ps -aq --filter "label=openinfra.database-name=$db_wid" 2>/dev/null | head -1)"
    [[ -n "$dbc" ]] && { echo "[106] last lines of the database container $dbc:" >&2; docker logs --tail 40 "$dbc" 2>&1 | grep -viE 'secret|password|seed|token|suri' >&2 || true; }
  fi
  if [[ -n "${tenantctl:-}" && -n "${chain:-}" ]]; then
    local l
    for l in ${db_lease:-} ${customer_lease:-} ${other_lease:-}; do
      echo "[106] lease $l status: $("$tenantctl" status --chain "$chain" --lease-id "$l" 2>&1 | tr '\n' ' ')" >&2
      echo "[106] lease $l escrow: $("$tenantctl" escrow status --chain "$chain" --lease "$l" 2>&1 | tr '\n' ' ')" >&2
    done
    if [[ -n "${db_dir:-}" && -d "${db_dir:-}" && -n "${owner_key:-}" ]]; then
      echo "[106] epoch record: $("$tenantctl" database record-held --dir "$db_dir" --wallet "$owner_key" --chain "$chain" 2>&1 | tr '\n' ' ')" >&2
    fi
  fi
  exit 1
}

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy
MDB_PG18_IMAGE="${MDB_PG18_IMAGE:-postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}"
export MDB_PG18_IMAGE
mdb_require_digest "$MDB_PG18_IMAGE"

# The shared binaries (agent-cli for the host Agent, and the rest) are built and set up by the helper, as suites 102 and 110 do.
ensure_shared_binaries
sudo setcap cap_chown+ep "$E2E_BIN_DIR/agent-cli" || fail "agent-cli cannot get CAP_CHOWN"
log "building tenantctl and mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
# The compose helpers talk to the runner's own Docker, never to the quota daemon exported below.
compose=(env -u DOCKER_HOST "${compose[@]}")

chain="${E2E_CHAIN:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"
work="$(mktemp -d)"
register_cleanup "rm -rf $work"

# The Compose Agent keeps its offers but takes no database: its switch is off for the whole suite.
OPENINFRA_AGENT_MANAGED_DATABASES=0 "${compose[@]}" up -d --no-deps --force-recreate provider-agent >/dev/null 2>&1 \
  || fail "could not restart the Compose Agent with the switch off"
register_cleanup "\"\${compose[@]}\" up -d --no-deps --force-recreate provider-agent >/dev/null 2>&1 || true"

# Two tenants, each funded as suite 95 funds its tenant. Keys are private to this run.
new_tenant() {
  local name="$1"
  (umask 077 && head -c 32 /dev/urandom >"$work/$name.key")
  local account
  account="$("$tenantctl" account --wallet "$work/$name.key" 2>/dev/null)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for $name"
  FUND_AMOUNT="${2:-}" SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$account:storage-tenant" >"$work/fund-$name.log" 2>&1 || fail "funding $name: $(cat "$work/fund-$name.log")"
  echo "$account"
}
# The owner funds its two escrows (test money, as suite 108 does), so the owner's
# wallet is funded with their total, and each escrow lasts through the suite at realistic use.
# The database lease gets 250000; the customer's and the other tenant's leases get 100000 each. Each tenant is
# funded with what its own escrows need plus the fee float, so the two funds total under the funder's balance.
DB_MAX_CHARGE=250000
LEASE_MAX_CHARGE=100000
owner_account="$(new_tenant owner $((DB_MAX_CHARGE + LEASE_MAX_CHARGE + 1120)))"
other_account="$(new_tenant other $((LEASE_MAX_CHARGE + 1120)))"

# One loopback mailbox for the Agent and the orders (as suites 99, 110 do).
mailbox_port=$((28106 + ${OPENINFRA_PORT_OFFSET:-0}))
mailbox_url="http://127.0.0.1:${mailbox_port}"
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 \
  >"$work/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "$mailbox_url/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1; break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $work/mailbox.log)"

# The chain spec of this dev chain, for the host Agent (as suites 102 and 110 do).
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$work/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export failed"

# The XFS quota disk and its own Docker daemon (suite 93's helper). Everything below uses that daemon.
env -u DOCKER_HOST docker network rm openinfra-isolated >/dev/null 2>&1 || true
mdb_quota_docker_start || fail "the quota disk cannot be prepared on this runner (see above)"
register_cleanup "mdb_quota_docker_stop"
docker pull -q "$MDB_PG18_IMAGE" >/dev/null || fail "the pinned PostgreSQL 18 image cannot be pulled"

# The customer image: the pinned PostgreSQL image with a program that stays up (submit takes no command),
# pushed to a local registry so the Agent can pull it by digest.
customer_dir="$work/customer-image"
mkdir -p "$customer_dir"
printf 'FROM %s\nENTRYPOINT ["sleep"]\nCMD ["infinity"]\n' "$MDB_PG18_IMAGE" >"$customer_dir/Dockerfile"
registry_name="e2e-106-registry-$RANDOM"
docker run -d --rm --name "$registry_name" -p 127.0.0.1:5106:5000 registry:2 >/dev/null \
  || fail "the local registry did not start"
register_cleanup "docker rm -f $registry_name >/dev/null 2>&1 || true"
for _ in $(seq 1 30); do curl -sf http://127.0.0.1:5106/v2/ >/dev/null && break; sleep 1; done
customer_repo="127.0.0.1:5106/e2e-106-customer"
docker build -q -t "$customer_repo:local" "$customer_dir" >/dev/null || fail "the customer image did not build"
docker push -q "$customer_repo:local" >/dev/null || fail "the customer image did not push"
customer_image="$(docker image inspect "$customer_repo:local" --format '{{index .RepoDigests 0}}')"
[[ "$customer_image" == *"@sha256:"* ]] || fail "the customer image has no digest"

# The host Agent: the switch on, tenant networks on, with a denied-account list that names no real account.
# The Agent's secrets directory must exist; it is removed at the end.
# A directory that was there before the suite is never removed: it may hold another Agent's secrets.
[[ -e /run/openinfra ]] || register_cleanup "sudo rm -rf /run/openinfra"
sudo install -d -m 0755 /run/openinfra || fail "cannot create /run/openinfra"
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" /run/openinfra/secrets || fail "cannot create the secrets directory"
export OPENINFRA_AGENT_MANAGED_DATABASES=1
export OPENINFRA_AGENT_TENANT_NETWORKS=true
export OPENINFRA_AGENT_TENANT_NETWORK_DENIED_ACCOUNTS="$(printf '0%.0s' $(seq 1 64))"
agent_port=50106
agent_dir="$work/agent"
agent_pid_file="$agent_dir/agent.pid"
# The Agent's database path reports itself at start: "running", or a refusal that would otherwise only
# show at row 2 as a lease that never becomes active. Fails at once on a refusal.
check_database_path_started() {
  wait_until 120 2 "the managed database path to start or refuse" bash -c "grep -qE 'the managed database path is running|new databases are refused until it is back|the managed database path has not started' '$agent_dir/start.log'" \
    || fail "the managed database path did not report a state (see $agent_dir/start.log)"
  if grep -qE 'new databases are refused until it is back|the managed database path has not started' "$agent_dir/start.log"; then
    grep -E 'new databases are refused until it is back|the managed database path has not started' "$agent_dir/start.log" | head -3 | sed -E 's/^/[106] agent: /' >&2
    fail "the managed database path is not running at start"
  fi
}

zone="e2e-106-$(unique_suffix)"
ensure_chainverify_tool
E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 E2E_AGENT_ZONE="$zone" \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_pid_file" "pull" "$mailbox_url" >/dev/null \
  || fail "the host Agent did not start"
# Wait for the Agent's encryption key and its on-chain offer before any order (as suite 101 does).
wait_until 120 2 "the host Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the host Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no host Agent account"
wait_until 180 5 "the host Agent's on-chain offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain" --account "$agent_account" \
  || fail "the host Agent has no on-chain offer"
check_database_path_started
agent_pid() { cat "$agent_pid_file"; }
restart_agent() {
  # $1 = the value of the switch for the restarted process
  local old
  old="$(agent_pid)"
  kill "$old" 2>/dev/null || true
  for _ in $(seq 1 30); do kill -0 "$old" 2>/dev/null || break; sleep 1; done
  OPENINFRA_AGENT_MANAGED_DATABASES="$1" launch_agent "$agent_dir" "$agent_pid_file" || fail "the host Agent did not restart"
  [[ "$1" == 1 ]] && check_database_path_started
  return 0
}

workload_id() { uuidgen | tr 'A-Z' 'a-z'; }
db_dir="$work/db-owner"
db_wid="$(workload_id)"
order_flags=(--chain "$chain" --mailboxes "$mailbox_url" --image "$MDB_PG18_IMAGE" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 20000 --zone "$zone")

for kept in order.txt connect.txt customer.txt other-submit.txt off-create.txt stop.txt; do remember_work_log "$work/$kept"; done
log "1. the order prints the provider notice before anything is paid"
"$tenantctl" database create --dir "$db_dir" --workload-id "$db_wid" --wallet "$work/owner.key" "${order_flags[@]}" \
  >"$work/order.txt" 2>&1 || true
notice_line="$(grep -n "a provider takes a managed database only when its database switch is on" "$work/order.txt" | head -1 | cut -d: -f1 || true)"
[[ -n "$notice_line" ]] || fail "the notice was not printed by the order"
db_lease="$(grep -oE 'lease[ =:]+[0-9]+' "$work/order.txt" | grep -oE '[0-9]+' | head -1 || true)"
if [[ -z "$db_lease" ]]; then
  echo "[106] the order's output:" >&2
  grep -viE 'secret|password|seed|private|token|suri' "$work/order.txt" | tail -n 40 >&2 || true
  fail "the order does not name its lease (its output is above)"
fi
lease_line="$(grep -nE 'lease[ =:]+[0-9]+' "$work/order.txt" | head -1 | cut -d: -f1 || true)"
(( notice_line < lease_line )) || fail "the notice is not printed before the lease is named"

# fund_escrow <lease> <wallet> <out-file> <cpu> <ram> [max-charge]: the tenant funds the lease's escrow, as a customer
# does. This suite's Agent sets no payment terms, so it would start a lease without one too.
owner_key="$work/owner.key"
fund_escrow() {
  local lease="$1" wallet="$2" out="$3" cpu="$4" ram="$5" max_charge="${6:-$LEASE_MAX_CHARGE}" provider state rc start end before after
  # The lease must be final on the chain before its escrow is funded: a lease read before its scheduling is final
  # has no state for the escrow to attach to.
  wait_until 120 3 "lease $lease is Created at the finalized head" bash -c "$tenantctl status --chain $chain --lease-id $lease | grep -qE 'state: +(Created|Active)$'" \
    || fail "lease $lease is not Created at the finalized head within 120 s"
  provider="$("$tenantctl" status --chain "$chain" --lease-id "$lease" | sed -n 's/^provider: *//p')"
  [[ "$provider" =~ ^[0-9a-f]{64}$ ]] || fail "no provider for lease $lease to fund its escrow"
  before="$("$tenantctl" account balance --wallet "$wallet" --chain "$chain" 2>&1 | tr '\n' ' ')"
  state="$("$tenantctl" status --chain "$chain" --lease-id "$lease" | sed -n 's/^state: *//p')"
  echo "[106] before escrow fund of lease $lease: state $state; owner balance: $before" >&2
  start="$(date +%s)"
  set +e
  "$tenantctl" escrow fund --wallet "$wallet" --chain "$chain" --lease "$lease" --provider "$provider" \
    --max-charge "$max_charge" --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores "$cpu" --ram-mb "$ram" --storage-gb 1 --network-mb-per-second 0 --yes >"$out" 2>&1
  rc=$?
  set -e
  end="$(date +%s)"
  echo "[106] escrow fund of lease $lease: exit $rc after $((end - start)) s; output:" >&2
  cat "$out" >&2
  after="$("$tenantctl" account balance --wallet "$wallet" --chain "$chain" 2>&1 | tr '\n' ' ')"
  state="$("$tenantctl" status --chain "$chain" --lease-id "$lease" | sed -n 's/^state: *//p')"
  echo "[106] after escrow fund of lease $lease: state $state; owner balance: $after" >&2
  [[ "$rc" -eq 0 ]] || fail "the escrow of lease $lease could not be funded (exit $rc)"
}
# A database lease declares its block's limits plus 1 millicore and 1 MB (tenantctl main.go, DK1). The escrow must
# name the declared figures exactly (UsageLimitsMismatch), so the database's escrow takes 501 and 129.
fund_escrow "$db_lease" "$owner_key" "$work/escrow-db.txt" 501 129 "$DB_MAX_CHARGE"

log "2. the lease is active; a customer container of the same tenant logs in by name, certificate checked"
wait_until 300 5 "the database lease reads as active" bash -c "$tenantctl status --chain $chain --lease-id $db_lease | grep -qE 'state: +Active$'" \
  || fail "the database lease did not become active"
# The Agent's start loop retries every 5 s and starts the database only once the lease reads Active on the
# finalized chain, so the container may appear a few seconds after the lease does.
wait_until 120 3 "the database container of this lease is running" bash -c "docker ps -q --filter label=openinfra.database-name=$db_wid | grep -q ." \
  || fail "the database container of this lease is not running (see the Agent log below)"
db_container="$(docker ps -q --filter "label=openinfra.database-name=$db_wid" | head -1)"
sysid_before="$(docker exec "$db_container" pg_controldata /var/lib/postgresql/18/docker | sed -n 's/^Database system identifier: *//p')"
[[ -n "$sysid_before" ]] || fail "the database's system identifier could not be read"
wait_until 120 3 "the database has an address on its tenant network" bash -c "docker inspect -f '{{range \$k,\$v := .NetworkSettings.Networks}}{{if ne \$k \"bridge\"}}{{\$v.IPAddress}} {{end}}{{end}}' '$db_container' | grep -qE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'" \
  || fail "the database has no address on its tenant network (see the Agent log below)"
# The string names the database only: no address is printed or passed (the name follows the container).
"$tenantctl" database connect --dir "$db_dir" >"$work/connect.txt" 2>&1 \
  || fail "the connection string is not readable (see $work/connect.txt)"
customer_wid="$(workload_id)"
"$tenantctl" submit --wallet "$work/owner.key" "${order_flags[@]//$MDB_PG18_IMAGE/$customer_image}" \
  --workload-id "$customer_wid" --database-connect-dir "$db_dir" \
  >"$work/customer.txt" 2>&1 || fail "the customer container was refused (see $work/customer.txt)"
wait_until 300 5 "the customer container is running" bash -c "docker ps -q --filter label=openinfra.workload_id=$customer_wid | grep -q ." \
  || fail "the customer container is not running"
customer_lease="$(grep -oE 'lease[ =:]+[0-9]+' "$work/customer.txt" | grep -oE '[0-9]+' | head -1 || true)"
[[ -n "$customer_lease" ]] || fail "the customer order names no lease (see $work/customer.txt)"
fund_escrow "$customer_lease" "$owner_key" "$work/escrow-customer.txt" 500 128
customer="$(docker ps -q --filter "label=openinfra.workload_id=$customer_wid" | head -1)"
login='PGPASSWORD="$(cat /run/openinfra/secrets/db-password)" psql "$(cat /run/openinfra/secrets/db-connection)"'
docker exec "$customer" sh -c 'grep -q "sslmode=verify-full" /run/openinfra/secrets/db-connection && ! grep -q hostaddr /run/openinfra/secrets/db-connection' \
  || fail "the customer's string does not ask for the full certificate check, or it holds an address"
# The row as the customer reads it: 42 when the login by name works. Runs in the container's shell only.
read_row() { docker exec "$1" sh -c "$login -Atc 'select v from t'" | grep -qx 42; }
# Layer by layer, from the customer's container, each with its own message: the name, the TCP port at the address
# the connection string carries, then the login. The address and the name are printed so a mismatch shows.
db_name="$db_wid.pgdb.openinfra.internal"
echo "[106] the customer's string names the database only: $db_name (database container $db_container)" >&2
wait_until 120 3 "the customer's container resolves the database's name" bash -c "docker exec '$customer' getent hosts '$db_wid.pgdb.openinfra.internal' >/dev/null" \
  || fail "layer name: the customer's container does not resolve $db_wid.pgdb.openinfra.internal (see the Agent log below)"
wait_until 120 3 "TCP to the database's name" bash -c "docker exec '$customer' bash -c 'exec 3<>/dev/tcp/$db_name/5432' >/dev/null 2>&1" \
  || fail "layer tcp: the customer's container cannot open TCP to $db_name:5432 (see the Agent log below)"
login_works() { docker exec "$1" sh -c "$login -Atc 'select 1'" 2>/dev/null | grep -qx 1; }
wait_until 120 3 "the database accepts the customer's login by name" login_works "$customer" \
  || { echo "[106] layer login: psql output from the customer's container:" >&2; docker exec "$customer" sh -c "$login -Atc 'select 1'" 2>&1 | tail -n 5 | sed -E 's/password[^ ]*/password=[redacted]/Ig' >&2 || true
       fail "layer login: the database does not accept the customer's login by name (see the Agent log below)"; }
docker exec "$customer" sh -c "$login -qc 'create table t(v int); insert into t values (42)'" >/dev/null 2>&1 \
  || fail "the customer container could not write the row by name with the certificate checked"
docker exec "$customer" sh -c "$login -Atc 'select v from t'" | grep -qx 42 \
  || fail "the customer container did not read its row back"

log "3. the row survives a restart of the database container and of the Agent"
docker restart "$db_container" >/dev/null || fail "could not restart the database container"
wait_until 180 5 "the database answers after its restart" read_row "$customer" \
  || fail "the row is not read back after the database restart"
restart_agent 1
wait_until 180 5 "the row is read back after the Agent restart" read_row "$customer" \
  || fail "the row is not read back after the Agent restart"

log "3b. after a stop during which another container took the database's address, the same string still connects"
# Test setup only, not a connection path: the address the database holds now, which a probe container takes.
db_ip_before="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if ne $k "bridge"}}{{$v.IPAddress}} {{end}}{{end}}' "$db_container" | awk '{print $1}')"
tenant_net="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if ne $k "bridge"}}{{$k}} {{end}}{{end}}' "$db_container" | awk '{print $1}')"
[[ "$db_ip_before" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && -n "$tenant_net" ]] || fail "the database's address or network is not readable for the move check"
# The Agent's start loop restarts a database that stopped on its own, every 5 s, so the Agent is stopped for the
# swap and started again after it: the order is certain, and the Agent starts the database that already exists.
old_agent="$(agent_pid)"
kill "$old_agent" 2>/dev/null || true
for _ in $(seq 1 30); do kill -0 "$old_agent" 2>/dev/null || break; sleep 1; done
docker stop "$db_container" >/dev/null || fail "could not stop the database container for the move check"
probe_base="e2e-106-probe-$(unique_suffix)"
probe_ip=""
for try in $(seq 1 10); do
  probe="$probe_base-$try"
  docker run -d --name "$probe" --network "$tenant_net" --entrypoint sleep "$customer_image" 900 >/dev/null \
    || fail "another container could not join the tenant network during the stop"
  probe_ip="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if eq $k "'"$tenant_net"'"}}{{$v.IPAddress}}{{end}}{{end}}' "$probe")"
  [[ "$probe_ip" == "$db_ip_before" ]] && break
  docker rm -f "$probe" >/dev/null 2>&1 || true
done
[[ "$probe_ip" == "$db_ip_before" ]] || fail "no probe took the database's address $db_ip_before in 10 tries (last $probe_ip): the move is not tested"
docker start "$db_container" >/dev/null || fail "the database container did not start again while the address was taken"
docker rm -f "$probe" >/dev/null 2>&1 || true
restart_agent 1
db_ip_after="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if ne $k "bridge"}}{{$v.IPAddress}} {{end}}{{end}}' "$db_container" | awk '{print $1}')"
[[ -n "$db_ip_after" && "$db_ip_after" != "$db_ip_before" ]] || fail "the database's address did not change ($db_ip_before, then ${db_ip_after:-none}): the move is not tested"
echo "[106] the database's address moved from $db_ip_before to $db_ip_after; the customer's string is unchanged" >&2
wait_until 180 5 "the same string reads the row after the move" read_row "$customer" \
  || fail "the customer's string does not reach the database after it moved to another address"

log "3c. the Agent restarts while its light client cannot reach the chain: the existing database starts again by itself once the chain is synced"
# The Agent reads the chain through its light client. The chain node stops, the database stops, and the Agent restarts
# with no chain to sync from. The Agent is started directly (not by restart_agent, which waits for the database to start).
# The chain node runs on the runner's own Docker, which the compose helpers use. The quota daemon exported
# above is another daemon, so the node is stopped and started through compose, never by a plain docker call
# on its ID. A stopped node is shown by its container and by its RPC: the RPC must stop answering.
chain_node_running() {
  local id
  id="$("${compose[@]}" ps -q blockchain-node 2>/dev/null | head -1)"
  [[ -n "$id" && "$(env -u DOCKER_HOST docker inspect -f '{{.State.Running}}' "$id" 2>/dev/null)" == true ]]
}
chain_node_stopped() {
  ! chain_node_running && ! curl -sf -m 3 -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' \
    "http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)/" >/dev/null
}
chain_node_running || fail "the chain node is not running"
# The Agent's genesis gate reads the node's genesis over RPC, and the node is down for this start. The node's
# genesis is read now, while it runs, and the gate below compares against that value. A genesis cannot change.
node_genesis_before_stop="$(node_genesis_hash)"
[[ "$node_genesis_before_stop" =~ ^0x[0-9a-f]{64}$ ]] || fail "the chain node's genesis cannot be read before it stops"
"${compose[@]}" stop blockchain-node >/dev/null || fail "could not stop the chain node"
wait_until 60 2 "the chain node has stopped: no running container and no RPC answer" chain_node_stopped \
  || fail "the chain node did not stop, so no stop is shown"
docker stop "$db_container" >/dev/null || fail "could not stop the database container"
old_agent="$(agent_pid)"
kill "$old_agent" 2>/dev/null || true
for _ in $(seq 1 30); do kill -0 "$old_agent" 2>/dev/null || break; sleep 1; done
# The saved genesis applies only to this start: the live function is kept, put back right after the Agent's
# start on success and on failure, so every later gate reads the running node again.
restore_live_node_genesis() {
  unset -f node_genesis_hash
  eval "$(declare -f live_node_genesis_hash | sed '1s/^live_node_genesis_hash/node_genesis_hash/')"
}
eval "live_$(declare -f node_genesis_hash)"
node_genesis_hash() { printf '%s\n' "$node_genesis_before_stop"; }
if ! OPENINFRA_AGENT_MANAGED_DATABASES=1 launch_agent "$agent_dir" "$agent_pid_file"; then
  restore_live_node_genesis
  fail "the host Agent did not restart while the chain was down"
fi
restore_live_node_genesis
sleep 60  # the Agent's start runs with the chain down
"${compose[@]}" start blockchain-node >/dev/null || fail "could not start the chain node"
rpc_port="$(e2e_port BLOCKCHAIN_RPC_PORT 9944)"
chain_synced() {
  curl -sf -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"system_health","params":[]}' \
    "http://127.0.0.1:$rpc_port/" | grep -q '"isSyncing":false'
}
wait_until 300 5 "the chain node reports it is synced again" chain_synced \
  || fail "the chain node did not sync again"
wait_until 300 5 "the existing database serves its row again" read_row "$customer" \
  || fail "the existing database did not start again by itself once the chain was synced"
# The restart may give the database a new container and a new address: later steps use the current ones.
db_container="$(docker ps -q --filter "label=openinfra.database-name=$db_wid" | head -1)"
[[ -n "$db_container" ]] || fail "the database container is not running after the restart"
db_ip_after="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{if ne $k "bridge"}}{{$v.IPAddress}} {{end}}{{end}}' "$db_container" | awk '{print $1}')"
[[ "$db_ip_after" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the database's address is not readable after the restart (container $db_container)"
echo "[106] after the restart the database is container $db_container at $db_ip_after" >&2

log "4. another tenant cannot reach the database: neither by its name nor by its address"
other_wid="$(workload_id)"
"$tenantctl" submit --wallet "$work/other.key" --chain "$chain" --mailboxes "$mailbox_url" --image "$customer_image" \
  --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --duration-blocks 20000 --zone "$zone" --workload-id "$other_wid" \
  >"$work/other-submit.txt" 2>&1 || fail "the other tenant's container was refused (see $work/other-submit.txt)"
other_lease="$(grep -oE 'lease[ =:]+[0-9]+' "$work/other-submit.txt" | grep -oE '[0-9]+' | head -1 || true)"
[[ -n "$other_lease" ]] || fail "the other tenant's order names no lease (see $work/other-submit.txt)"
fund_escrow "$other_lease" "$work/other.key" "$work/escrow-other.txt" 500 128
wait_until 300 5 "the other tenant container is running" bash -c "docker ps -q --filter label=openinfra.workload_id=$other_wid | grep -q ." \
  || fail "the other tenant's container is not running"
other_container="$(docker ps -q --filter "label=openinfra.workload_id=$other_wid" | head -1)"
wait_until 120 3 "the owner's container resolves the database's name" bash -c "docker exec '$customer' getent hosts '$db_wid.pgdb.openinfra.internal' >/dev/null" \
  || fail "the owner's container does not resolve the database's name (positive control)"
docker exec "$other_container" getent hosts localhost >/dev/null || fail "the other tenant container cannot run its lookup"
# A must-not-happen check: the other tenant's lookup is read after a fixed observation time, not once at once.
sleep 15
set +e
docker exec "$other_container" getent hosts "$db_wid.pgdb.openinfra.internal" >/dev/null 2>&1
lookup_rc=$?
set -e
if [[ "$lookup_rc" != "2" ]]; then
  fail "another tenant's container resolves the database's name"
fi
# By address: the owner's container opens the port (positive control, the same image and command), the other cannot.
open_port="timeout 10 bash -c 'exec 3<>/dev/tcp/$db_ip_after/5432'"
docker exec "$customer" sh -c "$open_port" >/dev/null 2>&1 \
  || fail "the owner's container cannot open the database's port by address (positive control)"
if docker exec "$other_container" sh -c "$open_port" >/dev/null 2>&1; then
  fail "another tenant's container opens the database's port by address"
fi

log "5. the switch is turned off on the Agent: the database keeps serving, and a new one is refused"
restart_agent 0
pid_env_switch="$(sudo cat /proc/"$(agent_pid)"/environ | tr '\0' '\n' | grep -x 'OPENINFRA_AGENT_MANAGED_DATABASES=0' || true)"
[[ -n "$pid_env_switch" ]] || fail "the restarted Agent does not carry the switch off in its environment"
wait_until 180 5 "the database serves its row with the switch off" read_row "$customer" \
  || fail "the database does not serve the row with the switch off"
third_wid="$(workload_id)"
volumes_before="$(docker volume ls -q | { grep -vE '^[0-9a-f]{64}$' || true; } | sort)"
"$tenantctl" database create --dir "$work/db-new" --workload-id "$third_wid" --wallet "$work/owner.key" "${order_flags[@]}" \
  >"$work/off-create.txt" 2>&1 || true
third_lease="$(grep -oE 'lease[ =:]+[0-9]+' "$work/off-create.txt" | grep -oE '[0-9]+' | head -1 || true)"
[[ -n "$third_lease" ]] || fail "the new database's order names no lease (see $work/off-create.txt)"
# The Agent received this order and refused it because of the switch, not for another reason.
wait_until 180 3 "the Agent refuses the new database because of the switch" bash -c "grep -F 'managed databases are off on this Agent' '$agent_dir/start.log' | grep -q 'lease_id=$third_lease'" \
  || fail "the Agent did not refuse the new database for the switch (lease $third_lease)"
sleep 60
third_status="$("$tenantctl" status --chain "$chain" --lease-id "$third_lease" 2>/dev/null)" \
  || fail "the new database's lease cannot be read: $third_status"
if grep -qE 'state: +Active$' <<<"$third_status"; then
  fail "the new database's lease became active with the switch off"
fi
if docker ps -aq --filter "label=openinfra.database-name=$third_wid" | grep -q .; then
  fail "a container was made for the new database with the switch off"
fi
if [[ "$(docker volume ls -q | { grep -vE '^[0-9a-f]{64}$' || true; } | sort)" != "$volumes_before" ]]; then
  fail "a volume was made for the new database with the switch off"
fi

log "5c. with the switch off, the held database's own lease is not refused: its customer connects and no refusal names it"
# The Agent does not deliver a lease again while it holds its record, so this row does not force a delivery: it checks
# that no refusal names the held lease and that its customer still connects. Row 5 above proves the refusal's text.
wait_until 180 5 "the customer connects with the switch off" read_row "$customer" \
  || fail "the customer cannot read its row with the switch off"
if grep -F 'managed databases are off on this Agent' "$agent_dir/start.log" | grep -q "lease_id=$db_lease"; then
  fail "the held database's lease (lease $db_lease) is refused with the switch off"
fi

log "5b. removal is refused while the lease is open"
remember_work_log "$work/remove-open.txt"
if "$tenantctl" database remove-record --dir "$db_dir" --wallet "$work/owner.key" --chain "$chain" --lease-id "$db_lease" \
  >"$work/remove-open.txt" 2>&1; then
  fail "remove-record succeeded while the lease was open"
fi
grep -q "is not over (state" "$work/remove-open.txt" \
  || fail "remove-record refused for another reason (see $work/remove-open.txt)"
[[ ! -e "$db_dir/record-removed" ]] || fail "the removal mark was written for an open lease"

log "6. the lease ends: the database container stops, and its volume is kept"
volume="$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{end}}{{end}}' "$db_container" | head -1)"
[[ -n "$volume" ]] || fail "the database container has no volume"
"$tenantctl" stop --wallet "$work/owner.key" --chain "$chain" --lease-id "$db_lease" >"$work/stop.txt" 2>&1 \
  || fail "the stop was refused (see $work/stop.txt)"
wait_until 180 5 "the database container has stopped" bash -c "! docker ps -q --filter label=openinfra.database-name=$db_wid | grep -q ." \
  || fail "the database container is still running after its lease ended"
# A clean stop removes the container (the volume stays): no container of this database is left, not even stopped.
wait_until 180 5 "the database container is removed" bash -c "! docker ps -aq --filter label=openinfra.database-name=$db_wid | grep -q ." \
  || fail "the database container is still there after its lease ended (a stopped container is not removed)"
docker volume inspect "$volume" >/dev/null 2>&1 || fail "the kept volume is gone before its 7 days"

log "7. the kept volume still holds the data"
sysid_after="$(docker run --rm -v "$volume:/data:ro" --entrypoint sh "$MDB_PG18_IMAGE" -c 'pg_controldata /data/18/docker' \
  | sed -n 's/^Database system identifier: *//p')"
[[ -n "$sysid_after" && "$sysid_after" == "$sysid_before" ]] \
  || fail "the kept volume is not the data of the database that ran (identifier $sysid_after, expected $sysid_before)"

log "8. after the lease ends, the record is removed and the deposit minus the fee comes back"
remember_work_log "$work/remove.txt"
balance_of() { "$tenantctl" account balance --wallet "$work/owner.key" --chain "$chain" | sed -n 's/^free: //p'; }
# The stop's own refund settles over the next blocks: read the balance until it stops moving, before and after.
settle_balance() {
  local prev="" cur="" i
  for i in $(seq 1 30); do
    cur="$(balance_of)"
    if [[ -n "$cur" && "$cur" == "$prev" ]]; then echo "$cur"; return 0; fi
    prev="$cur"
    sleep 10
  done
  return 1
}
before_remove="$(settle_balance)" || fail "the balance does not settle after the stop"
"$tenantctl" database remove-record --dir "$db_dir" --wallet "$work/owner.key" --chain "$chain" --lease-id "$db_lease" \
  >"$work/remove.txt" 2>&1 || fail "remove-record was refused after the lease ended (see $work/remove.txt)"
after_remove="$(settle_balance)" || fail "the balance does not settle after the removal"
moved=$(( after_remove - before_remove ))
# The deposit is 10 units and the removal's fee is 4 (runtime test the_prices_of_a_tenants_calls): the net is +6.
[[ "$moved" -eq 6 ]] || fail "the removal moved $moved units, expected +6 (the deposit of 10 minus the fee of 4)"
# The answer is on stdout; the plaintext-seed warning is on stderr and is not part of the answer.
held="$("$tenantctl" database record-held --dir "$db_dir" --wallet "$work/owner.key" --chain "$chain" 2>/dev/null)" \
  || fail "the record cannot be read after the removal: $held"
[[ "$held" == "record held: false" ]] || fail "the record is still on chain after the removal: $held"

log "9. a removed directory takes no new order"
remember_work_log "$work/reuse.txt"
if "$tenantctl" submit --database-dir "$db_dir" --workload-id "$(workload_id)" --wallet "$work/owner.key" "${order_flags[@]}" \
  >"$work/reuse.txt" 2>&1; then
  fail "a new order was accepted for a directory whose record was removed"
fi
grep -q "record of this database was removed" "$work/reuse.txt" \
  || fail "a new order for a removed directory was refused for another reason (see $work/reuse.txt)"

log "PASS"
