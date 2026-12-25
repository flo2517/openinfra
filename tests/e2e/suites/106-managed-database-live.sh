#!/usr/bin/env bash
# Suite 106: a managed database on the real chain, end to end on one provider (ADR-058, issue #350).
#
# One provider joins the real chain with the managed database switch on, which the suite sets for its own Agent
# only. A tenant creates a database through `tenantctl database create`; its lease is on chain; the Agent takes
# the signed spec and starts the server. The tenant connects from a client container on the server's own network
# (no mesh: this suite is on one provider), writes a row, and the container is restarted: the row is still there.
# Then the lease is stopped, and the database's volume is kept (retention starts).
#
# Not proven here: the mesh (ADR-065, PR #1480), backup and restore (not written yet).
#
# Needs: the stack up (make dev-up), a PostgreSQL 18 image by digest in MDB_PG18_IMAGE, and a host that resolves
# nothing special. Skips cleanly on a chain without the switch in its runtime, like suite 105.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries

# The pinned PostgreSQL 18 image by digest (ADR-058 section 1): the same one suite 93 uses.
MDB_PG18_IMAGE="${MDB_PG18_IMAGE:-postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579}"
[[ "$MDB_PG18_IMAGE" =~ ^[a-z0-9./-]+@sha256:[0-9a-f]{64}$ ]] || fail "not a digest reference: $MDB_PG18_IMAGE"
docker pull -q "$MDB_PG18_IMAGE" >/dev/null || fail "cannot pull $MDB_PG18_IMAGE"

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
E2E_BIN_DIR="${E2E_BIN_DIR:-$(mktemp -d)}"
export E2E_BIN_DIR
# The managed database switch needs CAP_CHOWN for the Agent (it hands a server key to the image's user), and the
# runner is not root: give the Agent binary that one capability, as suite 93's runner allows with sudo.
sudo setcap cap_chown+ep "$E2E_BIN_DIR/agent-cli" || fail "cannot give the Agent CAP_CHOWN (managed databases need it)"
getcap "$E2E_BIN_DIR/agent-cli" | grep -q cap_chown || fail "the Agent binary does not carry CAP_CHOWN"
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )
( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
tenantctl="$E2E_BIN_DIR/tenantctl"

# The switch is on for this suite's Agent only.
export OPENINFRA_AGENT_MANAGED_DATABASES=1

peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"

mailbox_url="http://127.0.0.1:28106"
mailbox_log="$test_dir/mailbox.log"
"$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:28106" --max-leases 8 --sweep-secs 10 --peer-records \
  >>"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true"
wait_until 15 1 "the mailbox" bash -c "curl -s -o /dev/null $mailbox_url/envelopes/1" \
  || fail "the mailbox never answered (see $mailbox_log)"

# The tenant's wallet, funded from the dev funder (as suite 99 does).
head -c 32 /dev/urandom >"$test_dir/tenant.key"
chmod 600 "$test_dir/tenant.key"
tenant_account="$("$tenantctl" account --wallet "$test_dir/tenant.key")"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$tenant_account:suite106-tenant" >"$test_dir/fund.log" 2>&1 || { cat "$test_dir/fund.log" >&2; fail "funding the tenant failed"; }

# One provider, pull mode, its own zone.
zone106="db106-$(date +%s)-$$"
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
E2E_AGENT_ZONE="$zone106" start_chain_mode_agent "$agent_dir" 50161 "$chain_spec_path" \
  "$agent_dir/agent.pid" pull "$mailbox_url" >/dev/null || fail "the Agent failed to join or start"
wait_until 120 2 "the Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the Agent never published its encryption key"
account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)"
# The offer check is the chain verifier: built into this suite's binary folder (suites 101 and 104 do the same).
ensure_chainverify_tool
wait_until_reporting 180 5 "the Agent's on-chain offer" --fatal 3 -- \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$account" \
  || {
    log "the Agent's offer lines (publish, refusal, funds, capabilities, databases):"
    log_grep "$agent_dir/start.log" -iE "offer|publish|refus|fund|capab|database" | tail -n 30 | sed 's/^/  | /' >&2
    log "the chain verifier's last answer:"
    "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$account" 2>&1 | tail -n 5 | sed 's/^/  | /' >&2 || true
    fail "the Agent's offer never landed"
  }

# Row 1 (create and start): the tenant creates the database; its lease is on chain; the server runs.
workload="$(uuidgen)"
database_dir="$test_dir/database"
create_out="$test_dir/create.out"
"$tenantctl" database create --dir "$database_dir" --workload-id "$workload" \
  --wallet "$test_dir/tenant.key" --chain "$chain_rpc" --mailboxes "$mailbox_url" \
  --image "$MDB_PG18_IMAGE" --cpu-millicores 250 --ram-mb 256 --storage-gb 1 \
  --zone "$zone106" --duration-blocks 20000 --wait-secs 180 \
  >"$create_out" 2>&1 || { cat "$create_out" >&2; fail "tenantctl database create failed"; }
lease="$(sed -n 's/^lease: *//p' "$create_out" | head -1)"
[[ -n "$lease" ]] || { cat "$create_out" >&2; fail "row 1: no lease in the create output"; }
server="openinfra-pg-$workload"
wait_until 240 3 "the database server running" \
  bash -c "[[ \"\$(docker inspect -f '{{.State.Running}}' $server 2>/dev/null)\" == true ]]" \
  || { docker logs "$server" 2>&1 | tail -20 >&2 || true; fail "row 1: the server $server is not running"; }
log "row 1  create, lease $lease on chain, server running: PASS"

# Row 2 (connect and write): a client container on the server's own network writes a row and reads it back.
network="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$server")"
address="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}" "$server")"
[[ -n "$network" && -n "$address" ]] || fail "row 2: the server has no network or address"
connect_out="$test_dir/connect.out"
"$tenantctl" database connect --dir "$database_dir" --address "$address" --show-password >"$connect_out" 2>&1 \
  || { cat "$connect_out" >&2; fail "row 2: tenantctl database connect failed"; }
password="$(sed -n 's/^password: *//p' "$connect_out" | head -1)"
conn="$(grep -v '^password:' "$connect_out" | grep -m1 'host' || true)"
[[ -n "$conn" && -n "$password" ]] || { cat "$connect_out" >&2; fail "row 2: no connection string or password"; }
client() { # SQL: runs it from a client container on the server's network, over TLS with the database's own root
  docker run --rm --network "$network" -v "$database_dir:$database_dir:ro" -e "PGPASSWORD=$password" \
    --entrypoint psql "$MDB_PG18_IMAGE" "$conn" -v ON_ERROR_STOP=1 -Atq -c "$1"
}
client "CREATE TABLE IF NOT EXISTS probe (v text); INSERT INTO probe VALUES ('kept-106');" >/dev/null \
  || fail "row 2: the write failed"
[[ "$(client "SELECT v FROM probe")" == "kept-106" ]] || fail "row 2: the row does not read back"
log "row 2  connect over TLS and write a row from the server's network: PASS"

# Row 3 (restart): the container restarts, the row is still there.
docker restart "$server" >/dev/null || fail "row 3: docker restart failed"
wait_until 180 3 "the server running again" \
  bash -c "[[ \"\$(docker inspect -f '{{.State.Running}}' $server 2>/dev/null)\" == true ]]" \
  || fail "row 3: the server did not run again after the restart"
[[ "$(client "SELECT v FROM probe")" == "kept-106" ]] || fail "row 3: the row is gone after the restart"
log "row 3  restart keeps the row: PASS"

# Row 4 (end): the lease is stopped; the database's volume is kept (retention starts).
"$tenantctl" stop --wallet "$test_dir/tenant.key" --chain "$chain_rpc" --lease-id "$lease" \
  >"$test_dir/stop.out" 2>&1 || { cat "$test_dir/stop.out" >&2; fail "row 4: tenantctl stop failed"; }
wait_until 240 3 "the server removed after the lease ended" \
  bash -c "! docker inspect $server >/dev/null 2>&1" || fail "row 4: the server is still there after the lease ended"
volume_count="$(docker volume ls -q --filter "name=openinfra-pgdata-" | wc -l)"
[[ "$volume_count" -ge 1 ]] || fail "row 4: no database volume is kept after the lease ended"
log "row 4  lease ended, server removed, its volume kept: PASS"

log "suite 106: all rows PASS"
