#!/usr/bin/env bash
# Suite 97: tenant snapshot backup and restore over real storage nodes (#349,
# ADR-057 on ADR-068 storage).
#
# Three disposable Provider Agents join the chain with their storage node on,
# as in suite 95. The tenant archives a small volume with the archive bridge,
# creates a snapshot (sealed, packed, signed) on the three nodes, stops one
# holder, then verifies and restores. The restored tree must match the source
# byte for byte, and restore must refuse once the snapshot key is gone.
#
# Asserted: create reports a snapshot; verify and restore succeed with one node
# stopped; the restored files equal the source files; restore refuses with the
# key file removed.
#
# Needs the Compose stack (`make dev-up`). Not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# ---- Database rows: Docker only, no chain, run first -----------------------
# A Postgres container is written to while one snapshot pass reads its volume.
#   Row 1: the pass publishes a copy under writes; the copy restores to a database
#          whose rows are 1..N with no holes and no torn payload.
#   Row 2: the pauses are lifted midway; the pass fails and publishes nothing.
db_image="${SNAPSHOT_DB_IMAGE:-postgres:16}"
(cd "$repo_root/provider-agent" && cargo build -q --locked -p agent-snapshot --bin pass-read)
pass_read="$repo_root/provider-agent/target/debug/pass-read"
db_work="$(mktemp -d)"
register_cleanup "sudo rm -rf \"$db_work\""
db_suffix="$RANDOM$RANDOM"
pg_container="pgw-$db_suffix"
pg_volume="pgv-$db_suffix"
pg_restore="pgr-$db_suffix"
register_cleanup "docker rm -f \"$pg_restore\" >/dev/null 2>&1 || true"
register_cleanup "docker rm -f \"$pg_container\" >/dev/null 2>&1 || true"
register_cleanup "docker volume rm -f \"$pg_volume\" >/dev/null 2>&1 || true"

docker volume create "$pg_volume" >/dev/null
docker run -d --name "$pg_container" \
  --label openinfra.managed=true --label openinfra.workload_id=w1 \
  -e POSTGRES_PASSWORD=pw -v "$pg_volume:/var/lib/postgresql/data" "$db_image" >/dev/null \
  || fail "start the database container"
wait_pg_ready() {
  for _ in $(seq 1 90); do
    docker exec "$1" pg_isready -U postgres >/dev/null 2>&1 && return 0
    sleep 1
  done
  fail "database $1 did not become ready"
}
wait_pg_ready "$pg_container"
docker exec "$pg_container" psql -U postgres -qc \
  "create table t (id int primary key, payload text)" || fail "create the table"

# Row 1: rows are written one by one, in order, while the pass runs.
(
  for i in $(seq 1 120); do
    docker exec "$pg_container" psql -U postgres -qc \
      "insert into t values ($i, repeat('x', 1000))" >/dev/null 2>&1 || true
  done
) &
writer_pid=$!
sleep 3
copy_1="$db_work/copy-1"
sudo -n "$pass_read" "$db_work/state-1" "$pg_volume" w1 "$copy_1" \
  || fail "row 1: the pass did not publish its copy under writes"
log "row 1: the pass published a copy while the database was being written to"
sudo -n chown -R 999:999 "$copy_1"
wait "$writer_pid" || true

docker run -d --name "$pg_restore" -e POSTGRES_PASSWORD=pw \
  -v "$copy_1:/var/lib/postgresql/data" "$db_image" >/dev/null || fail "restore the copy"
wait_pg_ready "$pg_restore"
read -r rows max_id torn < <(docker exec "$pg_restore" psql -U postgres -tAq -F' ' -c \
  "select count(*), coalesce(max(id), 0), count(*) filter (where length(payload) <> 1000) from t") \
  || fail "row 1: the restored copy does not answer queries"
[[ "$rows" -ge 1 ]] || fail "row 1: the restored copy has no rows"
[[ "$rows" == "$max_id" ]] || fail "row 1: rows have holes ($rows rows, highest id $max_id)"
[[ "$torn" == 0 ]] || fail "row 1: $torn torn rows in the restored copy"
log "row 1: the restored copy holds $rows rows, ids 1..$max_id, none torn"
docker rm -f "$pg_restore" >/dev/null

# Row 2: the pauses are lifted while the pass reads; the pass must fail and publish nothing.
copy_2="$db_work/copy-2"
sudo -n "$pass_read" "$db_work/state-2" "$pg_volume" w1 "$copy_2" --read-delay-ms 4000 \
  2>"$db_work/lift.err" &
pass_pid=$!
sleep 2
docker unpause "$pg_container" >/dev/null 2>&1 || true
set +e
wait "$pass_pid"
pass_status=$?
set -e
[[ "$pass_status" == 3 ]] || fail "row 2: a lifted pause must fail the pass (exit $pass_status)"
[[ ! -e "$copy_2" ]] || fail "row 2: a failed pass published an output directory"
grep -q "pass refused or failed" "$db_work/lift.err" || fail "row 2: no refusal reason was reported"
log "row 2: the pass failed when its pauses were lifted, and published nothing"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the archive bridge"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
(cd "$repo_root/provider-agent" && cargo build -q --locked -p agent-snapshot --bin archive-to-file)
bridge="$repo_root/provider-agent/target/debug/archive-to-file"
tenantctl="$E2E_BIN_DIR/tenantctl"

work="$(mktemp -d)"
register_cleanup "rm -rf \"$work\""

(umask 077 && head -c 32 /dev/urandom >"$work/storage.key")
tenant_key="$("$tenantctl" object key --key "$work/storage.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
head -c 32 /dev/urandom >"$work/root.seed" && chmod 600 "$work/root.seed" # a plain 32-byte root: secrets init now seals it under a passphrase, which these suites do not use
snapshot_key_id="$("$tenantctl" snapshot keygen --out "$work/snapshot.seed")"
[[ "$snapshot_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no snapshot key"
mkdir -p "$work/vault"
chmod 700 "$work/vault"

nodes=()
for i in 1 2 3; do
  cat >"$work/storage-$i.yaml" <<YAML
storage:
  enabled: true
  listen_address: 127.0.0.1:$((50190 + i))
  quota_bytes: 1000000000
  tenants:
    - public_key: "$tenant_key"
      quota_bytes: 500000000
YAML
  provider_id="$(start_provider_agent "$work/node-$i" "$((50193 + i))" "$work/storage-$i.yaml")" \
    || fail "storage node $i did not join: $provider_id"
  account="$(cd "$work/node-$i" && "$E2E_BIN_DIR/agent-cli" account)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for node $i"
  nodes+=("$account@127.0.0.1:$((50190 + i))")
done
node_list="$(IFS=,; echo "${nodes[*]}")"
log "three storage nodes are ACTIVE"

# The volume to snapshot: files of several sizes, one nested.
mkdir -p "$work/volume/sub"
printf 'small\n' >"$work/volume/small.txt"
head -c 300000 /dev/urandom >"$work/volume/blob.bin"
: >"$work/volume/empty"
printf 'nested\n' >"$work/volume/sub/nested.txt"
# Metadata the restore must reproduce: mode bits, a link inside the volume.
chmod 640 "$work/volume/small.txt"
chmod 750 "$work/volume/sub"
ln -s small.txt "$work/volume/link"
"$bridge" "$work/volume" "$work/stream.bin" || fail "archive the volume"

common=(--index "$work/snap-index.json" --root "$work/root.seed" --vault "$work/vault"
  --key "$work/storage.key" --chain "$chain" --nodes "$node_list")

"$tenantctl" snapshot create "${common[@]}" --snapshot-key "$work/snapshot.seed" \
  --stream "$work/stream.bin" --anchor-out "$work/anchor.json" >/dev/null \
  || fail "snapshot create"
log "snapshot created on three nodes"

kill "$(cat "$work/node-1/agent.pid")"
"$tenantctl" snapshot verify "${common[@]}" --anchor "$work/anchor.json" >/dev/null \
  || fail "verify with one node stopped"
mkdir -p "$work/restored"
"$tenantctl" snapshot restore "${common[@]}" --anchor "$work/anchor.json" \
  --dst "$work/restored" >/dev/null || fail "restore with one node stopped"
diff -r "$work/volume" "$work/restored" || fail "restored files differ from the source"
log "restored files equal the source with one node stopped"
[ "$(stat -c %a "$work/restored/small.txt")" = 640 ] || fail "restored mode of small.txt"
[ "$(stat -c %a "$work/restored/sub")" = 750 ] || fail "restored mode of sub"
[ "$(readlink "$work/restored/link")" = small.txt ] || fail "restored symlink"
log "restored mode bits and symlink equal the source"

# A restore must not write into a directory that already has content.
mkdir -p "$work/busy" && printf 'x\n' >"$work/busy/existing"
if "$tenantctl" snapshot restore "${common[@]}" --anchor "$work/anchor.json" \
  --dst "$work/busy" >/dev/null 2>&1; then
  fail "restore wrote into a non-empty directory"
fi
[ "$(cat "$work/busy/existing")" = x ] || fail "the existing file was touched"
log "restore refuses a non-empty destination and touches nothing"

# With the wrapper gone the restore must refuse, not fall back to anything.
rm -f "$work/vault"/*.dek
mkdir -p "$work/refused"
if "$tenantctl" snapshot restore "${common[@]}" --anchor "$work/anchor.json" \
  --dst "$work/refused" >/dev/null 2>&1; then
  fail "restore worked with the key wrapper removed"
fi
log "restore refuses once the key is gone"
log "PASS: suite 97"
