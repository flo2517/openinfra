#!/usr/bin/env bash
# Suite 111: usage metering on the running stack (ADR-078, ADR-029). A real workload runs on a disposable pull-mode
# Agent while the suite reads its container's CPU time and memory from Docker itself, and compares both with what the
# Control Plane recorded.
#
#   1. Defaults: with collection off, a running workload gets no statement.
#   2. Collection on: what a statement adds matches the use measured between the two readings, and never exceeds the
#      reservation times the time.
#   3. A Control Plane restart between readings counts nothing twice and loses nothing.
#   4. A stopped workload stops counting; one that never ran has nothing counted.
#   5. Network with no reserved bandwidth is not billed. With no billing date, nothing is invoiced.
# Then with a billing date, set a little ahead on this stack only, and a second real workload:
#   6. Nothing that began before the date is billed, even when it is read after it.
#   7. After the date, each invoice line is its statement's counters at the price (1 for a CPU core-second, a RAM
#      MB-second and a storage GB-second; nothing for the network here), and never more than the reservation.
#   8. A late reading, after the Control Plane was down, bills the gap once.
#
# A running workload is read once per 50 minutes, so the suite takes each reading by restarting the Control Plane: a
# Control Plane reads every running workload when it starts. It recreates the Compose Control Plane with collection on,
# with the settings the running one had, and puts the default back on exit.
#
# The billing date is final for a Control Plane, so the suite refuses a stack that has one, and deletes its own on
# exit, before the default Control Plane is put back. Not here: what runs after the last reading, which is not billed
# today, and a statement the Agent cut at its longest period, which takes an hour.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
command -v python3 >/dev/null || fail "python3 is needed"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox || fail "the mailbox does not build"
eval "$(agent_client_tls_env)"

[[ "$(control_plane_env OPENINFRA_METERING_COLLECTOR_ENABLED)" != "true" ]] \
  || fail "the stack's Control Plane already collects usage: this suite needs the default stack"
[[ -z "$(control_plane_env OPENINFRA_METERING_EPOCH)" \
  && "$(psql_exec "SELECT COUNT(*) FROM metering_epoch;" | tr -d '[:space:]')" == 0 ]] \
  || fail "the stack has a billing date: this suite would delete it"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- Cleanup, registered first so it runs last -----------------------------------------------------------------
user_id=""
delete_user() {
  [[ -z "$user_id" ]] || psql_exec "DELETE FROM api_keys WHERE user_id='$user_id'; DELETE FROM users WHERE user_id='$user_id';" >/dev/null 2>&1 || true
}
register_cleanup delete_user
metered_workloads=()
delete_metered_rows() {
  local id
  for id in ${metered_workloads[@]+"${metered_workloads[@]}"}; do
    psql_exec "DELETE FROM invoice_lines WHERE workload_id='$id'; DELETE FROM metering_evidence WHERE workload_id='$id';
      DELETE FROM metering_cursors WHERE workload_id='$id'; DELETE FROM metering_evidence_rejections WHERE workload_id='$id';
      DELETE FROM workloads WHERE workload_id='$id';" >/dev/null 2>&1 || log "cleanup: rows of $id were not all removed"
  done
}
register_cleanup delete_metered_rows

# --- The Control Plane, as it was started ----------------------------------------------------------------------
cp_container() { service_container_id control-plane; }
cp_label() { docker inspect --format "{{index .Config.Labels \"com.docker.compose.$1\"}}" "$(cp_container)"; }
IFS=, read -ra cp_files <<<"$(cp_label project.config_files)"
cp_project="$(cp_label project)"
[[ ${#cp_files[@]} -gt 0 && -n "$cp_project" ]] || fail "cannot read how the Control Plane was started"
cp_compose=(docker compose --env-file "$repo_root/.env" -p "$cp_project")
for file in "${cp_files[@]}"; do cp_compose+=(-f "$file"); done
# The settings the running Control Plane was given from the shell, so that recreating it changes only collection.
for name in OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED OPENINFRA_EVENT_LOG_EARLIER_SIGNERS \
  FRONTEND_RELEASE_PUBLIC_KEY FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY; do
  export "$name=$(control_plane_env "$name")"
done

# recreate_control_plane <true|false> [billing date] -- the Control Plane again, with usage collection on or off.
recreate_control_plane() {
  OPENINFRA_METERING_COLLECTOR_ENABLED="$1" OPENINFRA_METERING_EPOCH="${2:-}" \
    "${cp_compose[@]}" up -d --no-deps control-plane >&2 || return 1
  wait_service_healthy control-plane 120
}
restart_control_plane() {
  docker restart "$(cp_container)" >/dev/null || return 1
  wait_service_healthy control-plane 120
}
# Lines are counted, not matched with grep -q: under pipefail an early exit of grep fails the pipeline.
collector_announced() {
  local id
  id="$(cp_container)"
  [[ "$(docker logs --since "$(docker inspect --format '{{.State.StartedAt}}' "$id")" "$id" 2>&1 \
    | grep -c "metering usage collector enabled")" -ge 1 ]]
}
# A stored date stops a Control Plane that is not given it, so the date goes first.
date_set=0
restore_control_plane() {
  if [[ "$date_set" == 1 ]]; then
    psql_exec "DELETE FROM metering_epoch;" >/dev/null || log "cleanup: the billing date is still stored: DELETE FROM metering_epoch"
  fi
  [[ "$date_set" == 0 && "$(control_plane_env OPENINFRA_METERING_COLLECTOR_ENABLED)" != true ]] || recreate_control_plane false
}
register_cleanup restore_control_plane

# --- A disposable pull-mode Agent, in a zone of its own --------------------------------------------------------
chain="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
mailbox_port=28111
("$E2E_BIN_DIR/mailbox" --chain "$chain" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10) \
  >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
agent_dir="$(mktemp -d)"
provider_id="$(E2E_AGENT_ZONE=e2e-zone-meter start_chain_mode_agent "$agent_dir" 50111 "$chain_spec" "$agent_dir/agent.pid" \
  pull "http://127.0.0.1:${mailbox_port}")" || fail "the suite's Agent failed to join or start"

create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-usage-metering")"
user_id="$(sed -n 's/^user_id: //p' <<<"$create_user_output")"
api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$user_id" =~ ^[0-9a-f-]{36}$ && "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user did not return a user and key"

# The workload runs the image the stack's own Redis runs: it stays up with nothing to do, and has a shell.
image_ref="$(docker inspect --format '{{index .RepoDigests 0}}' "$(docker inspect --format '{{.Image}}' "$(service_container_id redis)")")"
[[ "$image_ref" == *@sha256:* ]] || fail "no digest for the stack's Redis image"

cpu_millicores=250
ram_mb=256
submit() { # <image@digest> -- prints the workload id
  local output id
  output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$1" 0.25 "$ram_mb" 0 3600 --zone e2e-zone-meter)"
  id="$(sed -n 's/^workload_id: //p' <<<"$output")"
  [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || return 1
  echo "$id"
}

workload="$(submit "$image_ref")" || fail "submit did not return a workload_id"
metered_workloads+=("$workload")
register_cleanup "release_workload \"$api_key\" \"$workload\""
wait_until 270 3 "workload $workload RUNNING" workload_state_is "$workload" RUNNING \
  || fail "workload $workload did not reach RUNNING (state $(workload_state "$workload"))"
[[ "$(psql_exec "SELECT provider_id FROM workloads WHERE workload_id='$workload';" | tr -d '[:space:]')" == "$provider_id" ]] \
  || fail "the workload did not go to the suite's Agent"
container="$(psql_exec "SELECT container_id FROM workloads WHERE workload_id='$workload';" | tr -d '[:space:]')"
[[ "$(docker inspect --format '{{.State.Running}}' "$container")" == "true" ]] || fail "the reported container is not running"
started="$(date -d "$(docker inspect --format '{{.State.StartedAt}}' "$container")" +%s)"

# A workload that never runs: its image is on a registry that nobody serves. Stopped while it is being retried.
never="$(submit "127.0.0.1:1/never@sha256:$(printf 'b%.0s' $(seq 1 64))")" || fail "submit did not return a workload_id"
metered_workloads+=("$never")
attempted() {
  [[ "$(docker logs "$(cp_container)" 2>&1 | grep "deployment attempt started" | grep -c "workload_id=$never")" -ge 1 ]]
}
wait_until 90 1 "a deployment attempt of $never" attempted || fail "no deployment attempt of the workload that cannot run"
OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$never" >/dev/null
register_cleanup "release_workload \"$api_key\" \"$never\""

# --- Steady load, and a meter of our own -----------------------------------------------------------------------
load() { # <container> -- memory, CPU and traffic that do not stop
  docker exec "$1" redis-cli config set save "" >/dev/null || return 1
  docker exec "$1" redis-cli eval \
    "for i=1,100 do redis.call('set','k'..i,string.rep('x',1048576)) end return 1" 0 >/dev/null || return 1
  docker exec -d "$1" sh -c 'while :; do :; done' || return 1
  # Traffic out of the container, to an address reserved for documentation: it is dropped further on.
  docker exec -d "$1" sh -c 'while :; do dd if=/dev/zero bs=1400 count=800 2>/dev/null | nc -u -w 1 192.0.2.1 9; sleep 5; done'
}
load "$container" || fail "cannot start the load"

# One line a second: time, CPU seconds used since the start, working-set bytes (usage without the reclaimable file
# cache, ADR-078), bytes sent.
cat >"$test_dir/meter.py" <<'PY'
import http.client, json, os, socket, sys, time

class Engine(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(self.path)

container, out = sys.argv[1:3]
host = os.environ.get("DOCKER_HOST", "")
path = host[len("unix://"):] if host.startswith("unix://") else "/var/run/docker.sock"
with open(out, "w", buffering=1) as log:
    while True:
        begun = time.time()
        try:
            engine = Engine(path)
            engine.request("GET", f"/containers/{container}/stats?stream=false&one-shot=true")
            stats = json.load(engine.getresponse())
            engine.close()
            memory = stats["memory_stats"]
            detail = memory.get("stats", {})
            cache = detail.get("inactive_file", detail.get("total_inactive_file", 0))
            sent = sum(n.get("tx_bytes", 0) for n in stats.get("networks", {}).values())
            cpu = stats["cpu_stats"]["cpu_usage"]["total_usage"] / 1e9
            log.write(f"{begun:.3f} {cpu:.3f} {max(memory['usage'] - cache, 0)} {sent}\n")
        except Exception as error:  # the container is gone after the stop
            print(error, file=sys.stderr)
        time.sleep(max(0, 1 - (time.time() - begun)))
PY
meter() { # <container> <file> -- sets meter_pid
  python3 -I "$test_dir/meter.py" "$1" "$2" 2>"$test_dir/meter.err" &
  meter_pid=$!
  register_cleanup "kill $meter_pid >/dev/null 2>&1 || true; wait $meter_pid 2>/dev/null || true"
}
samples="$test_dir/samples"
meter "$container" "$samples"

# used <from> <to> -- "<cpu core-seconds> <ram MB-seconds>" measured between two times; fails when the samples do not
# cover them.
cat >"$test_dir/used.py" <<'PY'
import sys

samples = [tuple(float(x) for x in line.split()) for line in open(sys.argv[1])]
start, end = float(sys.argv[2]), float(sys.argv[3])
if not samples or samples[0][0] > start + 3 or samples[-1][0] < end - 3:
    sys.exit("the samples do not cover the interval")

def at(moment, column):
    return min(samples, key=lambda s: abs(s[0] - moment))[column]

inside = [s for s in samples if start <= s[0] <= end]
ram = sum((b[0] - a[0]) * a[2] for a, b in zip(inside, inside[1:])) / (1024 * 1024)
print(round(at(end, 1) - at(start, 1)), round(ram))
PY
used() { python3 -I "$test_dir/used.py" "$samples" "$1" "$2"; }

# rows <workload> -- one line per statement: period end, CPU and RAM it added, CPU and RAM totals as signed, network
# billed, network as signed, final.
rows() {
  psql_exec "SELECT extract(epoch from period_end)::bigint, cpu_core_seconds, ram_mb_seconds,
    total_cpu_core_seconds, total_ram_mb_seconds, network_egress_mb + network_ingress_mb,
    total_network_egress_mb + total_network_ingress_mb, final_statement::int
    FROM metering_evidence WHERE workload_id='$1' ORDER BY sequence;" | tr -d '\r'
}
row_count() { rows "$1" | grep -c '|' || true; }
more_rows_than() { [[ "$(row_count "$1")" -gt "$2" ]]; }

sleep 10

# --- 1. Defaults: collection is off ----------------------------------------------------------------------------
restart_control_plane || fail "the Control Plane did not come back"
sleep 30
collector_announced && fail "the default Control Plane announces a usage collector"
[[ "$(row_count "$workload")" == 0 ]] || fail "a statement was recorded with collection off: $(rows "$workload")"
log "Row 1 passed: with the default settings a running workload got no statement"

# --- 2 and 3. Three readings, a Control Plane restart before each of the last two ------------------------------
recreate_control_plane true || fail "the Control Plane did not come back with collection on"
collector_announced || fail "the Control Plane did not announce its usage collector"
wait_until 330 3 "the first statement" more_rows_than "$workload" 0 \
  || fail "no first statement: $(docker logs --since 6m "$(cp_container)" 2>&1 | grep -i meter | tail -5)"
sleep 90
restart_control_plane || fail "the Control Plane did not come back"
wait_until 330 3 "the second statement" more_rows_than "$workload" 1 || fail "no statement after the first restart"
sleep 90
restart_control_plane || fail "the Control Plane did not come back"
wait_until 330 3 "the third statement" more_rows_than "$workload" 2 || fail "no statement after the second restart"

rows "$workload" >"$test_dir/rows"
log "statements (end|cpu|ram|total cpu|total ram|net|signed net|final):"
cat "$test_dir/rows" >&2
previous_end="" previous_cpu_total="" previous_ram_total="" segments=0 cpu_added=0 ram_added=0
while IFS='|' read -r end cpu ram cpu_total ram_total net _ _; do
  [[ -n "$end" ]] || continue
  # Never more in all than the Agent signed: nothing is counted twice.
  cpu_added=$((cpu_added + cpu)) ram_added=$((ram_added + ram))
  (( cpu_added <= cpu_total && ram_added <= ram_total )) \
    || fail "the statements add up to more than the Agent signed: cpu $cpu_added of $cpu_total, ram $ram_added of $ram_total"
  [[ "$net" == 0 ]] || fail "network was billed ($net MB) with no reserved bandwidth"
  if [[ -n "$previous_end" ]]; then
    seconds=$((end - previous_end))
    (( seconds >= 60 )) || fail "two statements ${seconds}s apart: the suite's readings are not the ones it took"
    read -r cpu_used ram_used < <(used "$previous_end" "$end") || fail "no measure of the interval"
    cpu_cap=$((cpu_millicores * seconds / 1000))
    ram_cap=$((ram_mb * seconds))
    (( cpu <= cpu_cap + 2 && ram <= ram_cap + 2 * ram_mb )) \
      || fail "more than the reservation over ${seconds}s: cpu $cpu of $cpu_cap, ram $ram of $ram_cap"
    cpu_want=$(( cpu_used < cpu_cap ? cpu_used : cpu_cap ))
    cpu_slack=$(( cpu_want / 10 > 3 ? cpu_want / 10 : 3 ))
    ram_slack=$(( ram_used / 10 > 200 ? ram_used / 10 : 200 ))
    (( cpu_used >= 10 && ram_used >= 5000 )) || fail "the load did nothing: cpu $cpu_used, ram $ram_used"
    (( cpu >= cpu_want - cpu_slack && cpu <= cpu_want + cpu_slack )) \
      || fail "CPU over ${seconds}s: billed $cpu core-seconds, measured $cpu_used (reserved $cpu_cap)"
    (( ram >= ram_used - ram_slack && ram <= ram_used + ram_slack )) \
      || fail "memory over ${seconds}s: billed $ram MB-seconds, measured $ram_used"
    log "over ${seconds}s: cpu billed $cpu measured $cpu_used (reserved $cpu_cap), ram billed $ram measured $ram_used"
    segments=$((segments + 1))
  fi
  previous_end="$end" previous_cpu_total="$cpu_total" previous_ram_total="$ram_total"
done <"$test_dir/rows"
(( segments >= 2 )) || fail "fewer than two intervals were compared"

# Nothing lost across the restarts: the additions reach the last signed totals (a statement may be trimmed by a second
# or so of CPU at the reservation).
sums() { psql_exec "SELECT COALESCE(SUM(cpu_core_seconds),0), COALESCE(SUM(ram_mb_seconds),0) FROM metering_evidence WHERE workload_id='$1';" | tr -d '[:space:]'; }
IFS='|' read -r cpu_sum ram_sum <<<"$(sums "$workload")"
(( previous_cpu_total - cpu_sum <= 2 * segments && previous_cpu_total >= cpu_sum && previous_ram_total == ram_sum )) \
  || fail "the statements add up to cpu $cpu_sum, ram $ram_sum; the Agent signed $previous_cpu_total, $previous_ram_total"
log "Rows 2 and 3 passed: use matched over $segments intervals, across two restarts, with nothing twice or lost"

# --- 4. Stop ---------------------------------------------------------------------------------------------------
sleep 20
OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload" >/dev/null
wait_until 90 2 "workload $workload STOPPED" workload_state_is "$workload" STOPPED || fail "the workload did not stop"
stopped="$(date +%s)"
kill "$meter_pid" >/dev/null 2>&1 || true
restart_control_plane || fail "the Control Plane did not come back"
final_recorded() { rows "$workload" | grep -q '|1$'; }
wait_until 330 3 "the final statement" final_recorded || fail "no final statement: $(rows "$workload")"
after_stop="$(sums "$workload")"
count_after_stop="$(row_count "$workload")"
IFS='|' read -r cpu_sum ram_sum <<<"$after_stop"
ran=$((stopped - started))
(( cpu_sum <= cpu_millicores * ran / 1000 + 1 && ram_sum <= ram_mb * ran )) \
  || fail "more than the reservation over the whole run (${ran}s): cpu $cpu_sum, ram $ram_sum"
IFS='|' read -r _ _ _ _ _ _ signed_net _ <<<"$(rows "$workload" | tail -n 1)"
[[ "$(psql_exec "SELECT COALESCE(SUM(network_egress_mb + network_ingress_mb),0) FROM metering_evidence WHERE workload_id='$workload';" | tr -d '[:space:]')" == 0 ]] \
  || fail "network was billed with no reserved bandwidth"
restart_control_plane || fail "the Control Plane did not come back"
sleep 30
[[ "$(row_count "$workload")" == "$count_after_stop" && "$(sums "$workload")" == "$after_stop" ]] \
  || fail "a stopped workload kept counting: $(rows "$workload")"
log "Row 4 passed: nothing counted after the stop; over the ${ran}s run, cpu $cpu_sum and ram $ram_sum stay within the reservation"

# Its state is logged, not asserted: a stop of a workload the Agent never recorded can stay STOPPING.
[[ -z "$(docker ps -aq --filter "name=openinfra-$never")" ]] || fail "the workload that should never run has a container"
[[ "$(sums "$never")" == "0|0" ]] || fail "use was counted for a workload that never ran: $(rows "$never")"
log "Row 4 passed: nothing counted for the workload that never ran (state $(workload_state "$never"), $(row_count "$never") statements)"

# --- 5. No reserved bandwidth, no billing date -----------------------------------------------------------------
sent_mb="$(awk 'NR == 1 { first = $4 } { last = $4 } END { printf "%d", (last - first) / 1048576 }' "$test_dir/samples")"
if [[ "${signed_net:-0}" -gt 0 ]]; then
  log "Row 5 passed: the Agent signed $signed_net MB of network (Docker saw ${sent_mb} MB sent) and none is billed"
else
  log "Row 5 NOT PROVEN for network: the Agent measured none (Docker saw ${sent_mb} MB sent), so billing zero shows nothing"
fi
# A charge of zero writes no invoice line, so with no billing date there is none.
lines="$(psql_exec "SELECT COUNT(*) FROM invoice_lines WHERE workload_id='$workload';" | tr -d '[:space:]')"
[[ "$lines" == 0 ]] || fail "$lines invoice lines with no billing date"
rejected="$(psql_exec "SELECT string_agg(reason || ': ' || COALESCE(detail,''), '; ') FROM metering_evidence_rejections WHERE workload_id='$workload';")"
[[ -z "${rejected//[[:space:]]/}" ]] || fail "statements were refused: $rejected"
log "With no billing date no invoice line was written, and no statement was refused"

# --- A second workload, and a billing date ---------------------------------------------------------------------
second="$(submit "$image_ref")" || fail "submit did not return a workload_id"
metered_workloads+=("$second")
register_cleanup "release_workload \"$api_key\" \"$second\""
wait_until 270 3 "workload $second RUNNING" workload_state_is "$second" RUNNING \
  || fail "workload $second did not reach RUNNING (state $(workload_state "$second"))"
container="$(psql_exec "SELECT container_id FROM workloads WHERE workload_id='$second';" | tr -d '[:space:]')"
started="$(date -d "$(docker inspect --format '{{.State.StartedAt}}' "$container")" +%s)"
load "$container" || fail "cannot start the load"
samples="$test_dir/samples-second"
meter "$container" "$samples"

epoch_at=$(( $(date +%s) + 90 ))
epoch="$(date -u -d "@$epoch_at" +%Y-%m-%dT%H:%M:%SZ)"
date_set=1
recreate_control_plane true "$epoch" || fail "the Control Plane did not come back with the billing date"
[[ "$(psql_exec "SELECT extract(epoch from starts_at)::bigint FROM metering_epoch;" | tr -d '[:space:]')" == "$epoch_at" ]] \
  || fail "the billing date $epoch was not stored"

# The lines of a workload's statements, in order: period end, CPU, RAM, storage and network added, then the line's
# CPU, RAM, storage, network and total amounts, and its price version; dashes where a statement has no line.
lines_of() {
  psql_exec "SELECT extract(epoch from e.period_end)::bigint, e.cpu_core_seconds, e.ram_mb_seconds,
    e.storage_gb_seconds, e.network_egress_mb + e.network_ingress_mb,
    COALESCE(i.cpu_amount::text,'-'), COALESCE(i.ram_amount::text,'-'), COALESCE(i.storage_amount::text,'-'),
    COALESCE(i.network_amount::text,'-'), COALESCE(i.total_amount::text,'-'), COALESCE(i.price_version::text,'-')
    FROM metering_evidence e LEFT JOIN invoice_lines i ON i.evidence_id = e.evidence_id
    WHERE e.workload_id='$1' ORDER BY e.sequence, i.created_at;" | tr -d '\r'
}
line_of() { lines_of "$second" | sed -n "${1}p"; }
unbilled() { # <statement number> <what it is>
  local line
  line="$(line_of "$1")"
  [[ "$(cut -d'|' -f6-11 <<<"$line")" == "-|-|-|-|-|-" ]] || fail "$2 was billed: $line"
}
# billed <statement number> -- its line is the statement's counters at the price, and matches the measured use.
billed() {
  local line previous end cpu ram storage a_cpu a_ram a_storage a_net total version seconds cpu_used ram_used
  line="$(line_of "$1")"
  previous="$(line_of $(($1 - 1)) | cut -d'|' -f1)"
  IFS='|' read -r end cpu ram storage _ a_cpu a_ram a_storage a_net total version <<<"$line"
  [[ "$version" == 1 && "$a_cpu" == "$cpu" && "$a_ram" == "$ram" && "$a_storage" == "$storage" && "$a_net" == 0 \
    && "$total" == $((cpu + ram + storage)) ]] || fail "statement $1: the line is not its counters at price 1: $line"
  seconds=$((end - previous))
  (( cpu <= cpu_millicores * seconds / 1000 + 2 && ram <= ram_mb * seconds + 2 * ram_mb && storage == 0 )) \
    || fail "statement $1: more than the reservation over ${seconds}s: $line"
  read -r cpu_used ram_used < <(used "$previous" "$end") || fail "no measure of the interval"
  local cpu_cap=$((cpu_millicores * seconds / 1000))
  local cpu_want=$(( cpu_used < cpu_cap ? cpu_used : cpu_cap ))
  local cpu_slack=$(( cpu_want / 10 > 3 ? cpu_want / 10 : 3 ))
  local ram_slack=$(( ram_used / 10 > 200 ? ram_used / 10 : 200 ))
  (( cpu >= cpu_want - cpu_slack && cpu <= cpu_want + cpu_slack && ram >= ram_used - ram_slack && ram <= ram_used + ram_slack )) \
    || fail "statement $1 over ${seconds}s: billed cpu $cpu ram $ram, measured $cpu_used $ram_used"
  log "statement $1, ${seconds}s: total $total = cpu $cpu + ram $ram at price 1 (measured $cpu_used and $ram_used)"
}

# --- 6. Nothing that began before the date ---------------------------------------------------------------------
wait_until 330 3 "the first statement" more_rows_than "$second" 0 || fail "no first statement"
(( $(date +%s) < epoch_at )) || fail "the first reading came after the date: nothing before it is shown"
sleep $(( epoch_at + 20 - $(date +%s) ))
restart_control_plane || fail "the Control Plane did not come back"
wait_until 330 3 "the second statement" more_rows_than "$second" 1 || fail "no second statement"
(( $(line_of 2 | cut -d'|' -f1) > epoch_at )) || fail "the second statement does not reach past the date: $(line_of 2)"
unbilled 1 "a statement read before the date"
unbilled 2 "a statement that began before the date and was read after it"
log "Row 6 passed: two statements, one read after the date for use that began before it, and no invoice line"

# --- 7. After the date -----------------------------------------------------------------------------------------
sleep 90
restart_control_plane || fail "the Control Plane did not come back"
wait_until 330 3 "the third statement" more_rows_than "$second" 2 || fail "no third statement"
billed 3
log "Row 7 passed: the first statement wholly after the date is billed, at the price, within the reservation"

# --- 8. A late reading -----------------------------------------------------------------------------------------
# Its id is read first: a stopped service has none to find.
down="$(cp_container)"
docker stop "$down" >/dev/null || fail "cannot stop the Control Plane"
sleep 120
docker start "$down" >/dev/null || fail "cannot start the Control Plane"
wait_service_healthy control-plane 120 || fail "the Control Plane did not come back"
wait_until 330 3 "the fourth statement" more_rows_than "$second" 3 || fail "no statement after the gap"
[[ "$(row_count "$second")" == 4 ]] || fail "the gap was read as more than one statement: $(lines_of "$second")"
(( $(line_of 4 | cut -d'|' -f1) - $(line_of 3 | cut -d'|' -f1) >= 120 )) || fail "the gap is not in the fourth statement"
billed 4
log "Row 8 passed: the gap with the Control Plane down is billed once"

OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$second" >/dev/null
wait_until 90 2 "workload $second STOPPED" workload_state_is "$second" STOPPED || fail "the workload did not stop"
stopped="$(date +%s)"
kill "$meter_pid" >/dev/null 2>&1 || true
restart_control_plane || fail "the Control Plane did not come back"
final_second() { rows "$second" | grep -q '|1$'; }
wait_until 330 3 "the final statement" final_second || fail "no final statement: $(rows "$second")"
# Every line is a statement's own counters, one line a statement, and all of them stay within the reservation over the
# run since the date. The first workload, stopped before the date, has none.
[[ "$(psql_exec "SELECT COUNT(*) FROM invoice_lines i JOIN metering_evidence e ON e.evidence_id = i.evidence_id
    WHERE i.workload_id='$second' AND i.total_amount <> e.cpu_core_seconds + e.ram_mb_seconds + e.storage_gb_seconds;" \
  | tr -d '[:space:]')" == 0 ]] || fail "a line is not its statement's counters: $(lines_of "$second")"
[[ "$(psql_exec "SELECT COUNT(*) - COUNT(DISTINCT evidence_id) FROM invoice_lines WHERE workload_id='$second';" \
  | tr -d '[:space:]')" == 0 ]] || fail "a statement has two lines: $(lines_of "$second")"
total="$(psql_exec "SELECT COALESCE(SUM(total_amount),0) FROM invoice_lines WHERE workload_id='$second';" | tr -d '[:space:]')"
after_date=$((stopped - epoch_at))
(( total > 0 && total <= cpu_millicores * after_date / 1000 + ram_mb * after_date + 2 * ram_mb )) \
  || fail "the lines add up to $total, over the reservation since the date (${after_date}s)"
[[ "$(psql_exec "SELECT COUNT(*) FROM invoice_lines WHERE workload_id IN ('$workload','$never');" | tr -d '[:space:]')" == 0 ]] \
  || fail "a workload that ended before the date was billed"
rejected="$(psql_exec "SELECT string_agg(reason || ': ' || COALESCE(detail,''), '; ') FROM metering_evidence_rejections WHERE workload_id='$second';")"
[[ -z "${rejected//[[:space:]]/}" ]] || fail "statements were refused: $rejected"
log "Rows 6 to 8: $total billed for ${after_date}s after the date; the workloads that ended before it, nothing"

echo "E2E usage-metering suite PASSED"
