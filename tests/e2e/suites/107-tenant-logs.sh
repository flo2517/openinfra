#!/usr/bin/env bash
# Suite 107: a tenant's logs on the running stack (ADR-053 Amendment 4, ADR-068 Amendment 2, #343).
#
# Setup: three storage nodes (joined Agents with their storage node on, as in suite 95) and a mailbox of the
# suite's own. A tenant with one key, its wallet, funded as in suite 104. That key is its storage client key too: the
# Agent takes a log grant only when the lease's own consumer signed it.
#
# Every row runs and prints its own result. A failed row does not stop the rows that do not depend on it;
# a row that needs another row's output reports that it has none.
#
#   row 1  a workload that logs: `tenantctl submit --logs` places the workload, then puts a write grant for its
#          log objects on the storage nodes through the mailbox, and saves the grant copy and the lease record.
#   row 2  reading its logs: `tenantctl logs --lease N` reads the lease's logs and exits 0. Needs row 1.
#   row 3  one storage node down: the strict read names it and exits 6. Needs row 1.
#   row 4  Agent restart while a container writes: no line lost or repeated, and new lines keep coming. Needs row 2.
#   row 5  provider rotates its key while the tenant has logs: lines under both keys are read. Needs row 4.
#   row 6  the tenant reads its logs with the Control Plane stopped. Needs row 2 and row 5's lines (the prefix check).
#          The Control Plane is started again whatever the read returns.
#   row 7  the metrics read with the Control Plane stopped. Needs the metrics reader and the grant's streams option
#          (#1631). A second workload is submitted with metrics in its grant, the Agent restarts with the metrics
#          switch on, and `logs --stream metrics` reads its samples before and after the Control Plane stops.
#
# The development switch OPENINFRA_TENANT_LOGS_ENABLED=true is set for the submits with --logs, and for every start of
# the log Agent (launch_log_agent): an Agent restarted without it writes no logs.
#
# Precondition: the full Compose stack is up (`make dev-up`), with the Agent in pull mode. Not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# shellcheck source=tests/e2e/lib/line_sequence.sh
. "$repo_root/tests/e2e/lib/line_sequence.sh"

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
# The wallet that pays is also the storage client key and the log key: the nodes list it, the grant is signed with it,
# and the reader reads with it.
(umask 077 && head -c 32 /dev/urandom >"$test_dir/wallet.key")
tenant="$("$tenantctl" account --wallet "$test_dir/wallet.key" 2>/dev/null)"
[[ "$tenant" =~ ^[0-9a-f]{64}$ ]] || fail "no wallet account"
tenant_key="$("$tenantctl" object key --key "$test_dir/wallet.key" 2>/dev/null)"
[[ "$tenant_key" =~ ^[0-9a-f]{64}$ ]] || fail "no storage public key"
grant_key_id="$("$tenantctl" object grant-key --key "$test_dir/wallet.key")"
[[ "$grant_key_id" =~ ^[0-9a-f]{64}$ ]] || fail "no grant key id"
"$tenantctl" secrets init --root "$test_dir/root.seed" >/dev/null
# The observation key: the Agent seals the logs to its public half, which goes into the grant at submit, and the reader
# opens them with the keystore. So it is made once, before the first submit.
printf '%s\n%s\n' suite-107-passphrase suite-107-passphrase \
  | "$tenantctl" keystore observation -out "$test_dir/observation.key" >"$test_dir/observation.out" \
  || fail "no observation keystore"
sed -n 's/^observation public key.*: *\([0-9a-f]*\)$/\1/p' "$test_dir/observation.out" >"$test_dir/observation.pub"
[[ -s "$test_dir/observation.pub" ]] || fail "no observation public key"
SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant:suite107-tenant" \
  >"$test_dir/fund.log" 2>&1 || fail "funding the tenant: $(cat "$test_dir/fund.log")"

# --- the mailbox the grant is put to, and the storage nodes read from -----------
mailbox=http://127.0.0.1:50195
"$E2E_BIN_DIR/mailbox" --chain "$chain" --listen 127.0.0.1:50195 --storage-records --log-grants \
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

# The storage nodes must not take the customer's lease: each one offers its capacity on chain once it can
# start a workload, and an earlier run placed row 1 on storage node 3. Pause them so their offers leave the chain
# before the log Agent is started; the storage service keeps running. Cleanup resumes them (best effort) on exit.
for i in 1 2 3; do
  (cd "$test_dir/node-$i" && timeout 240 "$E2E_BIN_DIR/agent-cli" pause) >/dev/null 2>&1 \
    || fail "storage node $i could not pause, so its offer could take the lease"
  register_cleanup "(cd '$test_dir/node-$i' && timeout 240 '$E2E_BIN_DIR/agent-cli' resume) >/dev/null 2>&1 || true"
  log "storage node $i paused: no offer on chain"
done

# --- the log Agent: the customer's workload runs on it (pull mode, the log switch on at its start). The Compose
# Agent is stopped for this suite, so the lease can only land here; cleanup starts it again.
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$(blockchain_node_peer_id)" \
  || fail "chain spec export failed"
# A stopped Agent keeps its offer on chain (the pallet has no offer expiry), and run 51785662461 placed row 1 on the
# stopped Compose Agent. So its offer is withdrawn while it still runs, with `pause`, before it is stopped. Cleanup
# starts it and resumes it, so the rest of the stack offers again.
if ! pause_out="$("${compose[@]}" exec -T provider-agent openinfra-agent pause 2>&1)"; then
  echo "$pause_out" >&2
  fail "could not withdraw the Compose Agent's offer before stopping it"
fi
log "the Compose Agent's offer is off the chain: $(tail -n 1 <<<"$pause_out")"
"${compose[@]}" stop provider-agent >/dev/null 2>&1 || fail "could not stop the Compose Agent"
register_cleanup "docker compose --env-file '$repo_root/.env' -f '$repo_root/deployments/docker-compose.yml' start provider-agent >/dev/null 2>&1 && docker compose --env-file '$repo_root/.env' -f '$repo_root/deployments/docker-compose.yml' exec -T provider-agent openinfra-agent resume >/dev/null 2>&1 || true"
log_dir="$test_dir/log-agent"
log_pid_file="$test_dir/log-agent.pid"
register_cleanup "kill \$(cat '$log_pid_file' 2>/dev/null) >/dev/null 2>&1 || true"
# The storage nodes and the mailbox are on this runner's loopback: the Agent dials them only with the dev opt-in.
log_provider="$(OPENINFRA_TENANT_LOGS_ENABLED=true AGENT_ALLOW_HTTP_MAILBOXES=true E2E_AGENT_ALLOW_LOOPBACK_LOCATORS=1 E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 \
  E2E_AGENT_ENROLL=1 start_chain_mode_agent "$log_dir" 50190 "$chain_spec_path" "$log_pid_file" "pull" "$mailbox")" \
  || fail "the log Agent did not join and start (see $log_dir/start.log)"
log "log Agent joined as $log_provider"

# The image of the workload writes numbered lines ("line 1", "line 2", ...), one every half second, so the rows can
# check what the reader read: none missing, none twice. Built on busybox 1.36 and pushed to a throwaway registry on
# this runner's loopback, then referenced by digest (as suite 98 does).
writer_registry=e2e-107-line-registry
docker run -d --rm --name "$writer_registry" -p 127.0.0.1:5057:5000 registry:2 >/dev/null \
  || fail "suite 107: could not start the throwaway registry for the line writer"
register_cleanup "docker stop $writer_registry >/dev/null 2>&1 || true"
writer_dir="$test_dir/line-writer"
mkdir -p "$writer_dir"
printf '%s\n' 'FROM busybox:1.36' 'ENTRYPOINT ["/bin/sh","-c","i=0; while true; do i=$((i+1)); echo \"line $i\"; sleep 0.5 || sleep 1; done"]' >"$writer_dir/Dockerfile"
docker build -q -t 127.0.0.1:5057/e2e-line-writer:local "$writer_dir" >/dev/null \
  || fail "suite 107: could not build the line writer image"
docker push -q 127.0.0.1:5057/e2e-line-writer:local >/dev/null \
  || fail "suite 107: could not push the line writer image"
image="$(docker inspect --format='{{index .RepoDigests 0}}' 127.0.0.1:5057/e2e-line-writer:local)"

# --- rows ------------------------------------------------------------------------
passed=()
failed=()
skipped=()
row() {
  # row <name> <function> -- runs one row in its own subshell and records its result. Never exits.
  local name="$1" fn="$2"
  local rc=0
  ( "$fn" ) || rc=$?
  if [[ "$rc" == 0 ]]; then
    passed+=("$name")
    log "Row $name PASSED"
  elif [[ "$rc" == 2 ]]; then
    skipped+=("$name")
    log "Row $name NOT RUN"
  else
    failed+=("$name")
    log "Row $name FAILED"
  fi
}

# stop_log_agent: the log Agent exits and releases its state before anything else touches it.
stop_log_agent() {
  local pid
  pid="$(cat "$log_pid_file" 2>/dev/null)" || return 1
  kill "$pid" 2>/dev/null || true
  wait_until 60 1 "the log Agent to exit" bash -c "! kill -0 $pid 2>/dev/null" || return 1
}

# launch_log_agent: restarts the log Agent with the log switch on, as its first start has it.
launch_log_agent() {
  OPENINFRA_TENANT_LOGS_ENABLED=true launch_agent "$log_dir" "$log_pid_file"
}

# fund_lease <lease> <provider> <out-file>: the tenant funds the lease's escrow. The log Agent has payment terms, so it
# starts no container before this.
fund_lease() {
  "$tenantctl" escrow fund --wallet "$test_dir/wallet.key" --chain "$chain" --lease "$1" --provider "$2" \
    --max-charge 400 --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --network-mb-per-second 0 --yes >"$3" 2>&1 \
    || { cat "$3" >&2; log "the escrow of lease $1 could not be funded"; return 1; }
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
      --logs --log-key "$test_dir/wallet.key" --log-observation-key "$test_dir/observation.pub" --log-day-bytes 1000000 --log-total-bytes 10000000 \
      --log-copy "$copy" --allow-http-mailboxes >"$out" 2>&1
  ) || { cat "$out" >&2; log "row 1: submit --logs exited non-zero"; return 1; }
  lease="$(sed -n 's/^lease: *//p' "$out" | head -n 1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; log "row 1: no lease in the output"; return 1; }
  local provider expected
  provider="$(sed -n 's/^provider: *//p' "$out" | head -n 1)"
  expected="$(cd "$log_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
  [[ "$provider" == "$expected" ]] || { cat "$out" >&2; log "row 1: the lease went to $provider, not to the log Agent $expected"; return 1; }
  [[ -s "$copy" ]] || { log "row 1: the grant copy was not saved at $copy"; return 1; }
  compgen -G "$test_dir/logs-lease-*-$lease.json" >/dev/null || { log "row 1: the lease record was not saved"; return 1; }
  fund_lease "$lease" "$provider" "$dir/escrow.out" || return 1
  echo "$lease" >"$test_dir/row1.lease"
  log "row 1: lease $lease placed, grant copy and lease record saved, escrow funded"
}

# read_logs <out-file> [flags...]: the reader on row 1's lease. Prints nothing; its exit code is the result.
read_logs() {
  local out="$1" lease
  shift
  lease="$(cat "$test_dir/row1.lease" 2>/dev/null)" || { log "no lease from row 1"; return 1; }
  local record
  record="$(compgen -G "$test_dir/logs-lease-*-$lease.json" | head -n 1)"
  printf '%s\n' suite-107-passphrase | "$tenantctl" logs --lease "$lease" --record "$record" --chain "$chain" \
    --index "$test_dir/index.json" --root "$test_dir/root.seed" --key "$test_dir/wallet.key" \
    --statement "$(cat "$test_dir/statement.path")" --pin "$test_dir/pin" --observation-keystore "$test_dir/observation.key" \
    "$@" >"$out" 2>&1
}

# read_until_lines <out-file> <count> [flags...]: reads until the output holds that many lines of the writer, for five
# minutes at most. The Agent sends a batch at 256 records or after a second without one, and the writer never pauses that
# long: so its lines arrive 256 at a time, about every 130 seconds.
read_until_lines() {
  local out="$1" want="$2" waited=0
  shift 2
  while true; do
    if read_logs "$out" "$@" && (( $(line_numbers "$out" | wc -l) >= want )); then return 0; fi
    (( waited < 300 )) || { cat "$out" >&2; log "no $want lines read within 300s"; return 1; }
    sleep 5
    waited=$((waited + 5))
  done
}

# write_statement <row>: the statement of the log Agent's key in force, in a file of that row's own, since
# provider-key-statement never overwrites one. The reads use the last one written (statement.path).
write_statement() {
  local genesis file="$test_dir/statement-$1"
  genesis="$(curl -fsS -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' "$chain" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"][2:])')" || return 1
  (cd "$log_dir" && "$E2E_BIN_DIR/agent-cli" provider-key-statement --genesis-hex "$genesis" --out "$file") >/dev/null || return 1
  echo "$file" >"$test_dir/statement.path"
}

row2_read_logs() {
  # Needs row 1's lease. A read that is complete reads the container's stdout and exits 0.
  write_statement row2 || { log "row 2: could not write the key statement"; return 1; }
  read_until_lines "$test_dir/row2.out" 3 || return 1
  grep -q "stdout" "$test_dir/row2.out" || return 1
  check_sequence "$test_dir/row2.out" 3 || { log "row 2: the lines read are not complete"; return 1; }
}

row3_storage_node_down() {
  # Needs row 2. With storage node 3 stopped, the reader still reads the other nodes, names node 3 as
  # unanswered, and under --strict exits 6 (incomplete). Node 3 is stopped only, and its cleanup stays in place.
  local pid_file="$test_dir/node-3/agent.pid" pid out="$test_dir/row3.out" rc=0
  [[ -s "$pid_file" ]] || { log "row 3: storage node 3 has no pid file"; return 1; }
  pid="$(cat "$pid_file")"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  read_logs "$out" --strict || rc=$?
  [[ "$rc" == 6 ]] || { cat "$out" >&2; log "row 3: the strict read exited $rc, want 6"; return 1; }
  # The reader names a node by its address, as the lease record holds it.
  grep -qF "node did not answer: ${nodes[2]##*@} " "$out" || { cat "$out" >&2; log "row 3: the stopped node is not named"; return 1; }
  log "row 3: stopped node named, strict read exits 6"
}

row4_agent_restart() {
  # Needs row 2. The stack's Agent restarts while its container writes; the read afterwards shows no false loss.
  stop_log_agent || { log "row 4: the log Agent did not stop"; return 1; }
  # The "before" read is taken right after the stop, so it holds every line confirmed before the kill.
  read_until_lines "$test_dir/row4-before.out" 3 || { log "row 4: the read right after the stop is short"; return 1; }
  launch_log_agent || { log "row 4: could not restart the log Agent"; return 1; }
  # A first read after the restart, then one that must hold more: those lines were sent by the restarted Agent.
  read_until_lines "$test_dir/row4-first.out" 3 || return 1
  read_until_lines "$test_dir/row4.out" "$(( $(line_numbers "$test_dir/row4-first.out" | wc -l) + 10 ))" || return 1
  # The Agent has no clean stop, so it declares the numbers it had reserved as a gap of unknown size (ADR-053 Amendment 5).
  # The reader must print exactly one such gap, and it must sit at the stop: every line read before the stop comes
  # before it, and no line read after the restart comes before it.
  if (( $(grep -c "^declared gap" "$test_dir/row4.out") != 1 )) \
    || grep "^declared gap" "$test_dir/row4.out" | grep -qv "an unknown number of lines may be missing"; then
    cat "$test_dir/row4.out" >&2
    log "row 4: the read after the restart does not report exactly one declared gap"
    return 1
  fi
  # The Agent reserves numbers in blocks of 256 (log_session.rs RESERVE_BLOCK). A kill leaves the reserved block the
  # Agent never sealed as the gap, so the gap must start right after the last sequence read before the stop, and
  # the first record after it must start the next block. Records are "<sequence>TAB<payload>".
  local gap_from gap_to last_before next_after
  gap_from="$(sed -nE 's/^declared gap: sequences ([0-9]+) through ([0-9]+).*/\1/p' "$test_dir/row4.out")"
  gap_to="$(sed -nE 's/^declared gap: sequences ([0-9]+) through ([0-9]+).*/\2/p' "$test_dir/row4.out")"
  last_before="$(awk -F'\t' '$1 ~ /^[0-9]+$/ {print $1}' "$test_dir/row4-before.out" | sort -n | tail -n 1)"
  next_after="$(awk -F'\t' 'seen && $1 ~ /^[0-9]+$/ {print $1; exit} /^declared gap/ {seen=1}' "$test_dir/row4.out")"
  if [[ "$last_before" != "$((gap_from - 1))" || "$next_after" != "$((gap_to + 1))" ]]; then
    cat "$test_dir/row4-before.out" >&2
    echo "row 4: the last sequence read before the stop is ${last_before:-none}; the gap is $gap_from through $gap_to; the next record is ${next_after:-none}" >&2
    log "row 4: the declared gap is not at the stop"
    return 1
  fi
  check_sequence "$test_dir/row4.out" 3 || { log "row 4: the lines read after the restart are not complete"; return 1; }
  check_prefix "$test_dir/row4-before.out" "$test_dir/row4.out" || { log "row 4: the read lost or repeated lines read before the stop"; return 1; }
}

row5_key_rotation() {
  # Needs row 2. The log Agent rotates its key with the Control Plane up (as suite 112 does). The read afterwards
  # accepts the changed key only with the statement kept from before the rotation.
  local rotate_out before_last during old_statement
  # The shared dev client identity is exported for every suite process. An Agent that presents it never uses the leaf its
  # join stores, so it could not join again after the rotation (run 51835934382). The log Agent runs without it from here,
  # as a provider's Agent does; nothing else in this suite depends on it.
  unset TLS_CERT_FILE TLS_KEY_FILE
  before_last="$(line_numbers "$test_dir/row4.out" | tail -n 1)"
  old_statement="$(cat "$test_dir/statement.path")" || { log "row 5: no statement from before the rotation"; return 1; }
  stop_log_agent || { log "row 5: the log Agent did not stop before the rotation"; return 1; }
  # The rotation is signed by the provider account, so the account needs fees (as suite 112 does).
  local log_account
  log_account="$(cd "$log_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
  SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$log_account:suite107-rotation" >/dev/null || { log "row 5: could not top up the log Agent's account"; return 1; }
  rotate_out="$(cd "$log_dir" && env -u OPENINFRA_AGENT_PORTAL_KEYS_FILE "$E2E_BIN_DIR/agent-cli" rotate-key 2>&1)" \
    || { echo "$rotate_out" >&2; log "row 5: rotate-key failed"; return 1; }
  grep -q "^Rotated: the provider account" <<<"$rotate_out" \
    || { echo "$rotate_out" >&2; log "row 5: rotate-key did not report a new key"; return 1; }
  write_statement row5 || { log "row 5: no new statement"; return 1; }
  # Without the shared dev identity, as suite 112 does: with TLS_CERT_FILE set a join stores no new certificate, and the
  # rotated Agent would present its old one for ever. This row runs in its own subshell.
  unset TLS_CERT_FILE TLS_KEY_FILE
  launch_log_agent || { log "row 5: the rotated log Agent did not start"; return 1; }
  wait_until 300 3 "the rotated log Agent to join again and have its heartbeat accepted" \
    bash -c "grep -q 'joining again' '$log_dir/start.log' && grep -q 'heartbeat accepted' '$log_dir/start.log'" \
    || { tail -n 120 "$log_dir/start.log" >&2 || true; log "row 5: the rotated log Agent did not join again (see $log_dir/start.log)"; return 1; }
  # The rotated Agent must have sent lines before the read, or the read would prove nothing about the new key. Every read
  # from here on needs the old statement too: the batches from before the rotation are signed under the old key.
  echo "$old_statement" >"$test_dir/old-statement.path"
  read_until_lines "$test_dir/row5.out" "$(( $(line_numbers "$test_dir/row4.out" | wc -l) + 10 ))" \
    --accept-changed-key --old-statement "$old_statement" \
    || { cat "$test_dir/row5.out" >&2; log "row 5: the read after the rotation failed"; return 1; }
  grep -q "stdout" "$test_dir/row5.out" || { cat "$test_dir/row5.out" >&2; log "row 5: no stdout after the rotation"; return 1; }
  # The lines written while the rotation and the rejoin were going on: each must be read, and none may be missing.
  during="$(line_numbers "$test_dir/row5.out" | awk -v b="${before_last:-0}" '$1 > b' | wc -l)"
  (( during > 0 )) || { cat "$test_dir/row5.out" >&2; log "row 5: no line was written from the rotation on"; return 1; }
  check_sequence "$test_dir/row5.out" 3 || { log "row 5: the lines read after the rotation are not complete"; return 1; }
  check_prefix "$test_dir/row4.out" "$test_dir/row5.out" || { log "row 5: the read lost or repeated lines read before the rotation"; return 1; }
  check_grew "$test_dir/row4.out" "$test_dir/row5.out" 10 || { log "row 5: no new lines after the rotation"; return 1; }
  log "row 5: $during lines were written from the rotation on (after sequence ${before_last:-0}); none is missing, the sequence check covers them"
  # The reader names each key counter only when it read batches under more than one.
  (( $(grep -c 'are signed under key counter' "$test_dir/row5.out") >= 2 )) \
    || { cat "$test_dir/row5.out" >&2; log "row 5: no batch under the new key was read"; return 1; }
}

# row 6: the tenant reads its logs with the Control Plane stopped. The read uses the chain, the lease record and the
# storage nodes only (ADR-053: "readable without the Control Plane"). The Control Plane is started again whatever happens.
row6_read_with_control_plane_stopped() {
  # Needs row 2 and row 5's lines for the prefix check: rows 2, 4 and 5 read the same log, so the lines read before
  # must still be whole here.
  local cp_id read_rc=0
  cp_id="$(service_container_id control-plane)"
  [[ -n "$cp_id" ]] || { log "row 6: no Control Plane container to stop"; return 1; }
  register_cleanup "docker start '$cp_id' >/dev/null 2>&1 || true"
  docker stop "$cp_id" >/dev/null || { log "row 6: could not stop the Control Plane"; return 1; }
  read_until_lines "$test_dir/row6.out" 3 --old-statement "$(cat "$test_dir/old-statement.path" 2>/dev/null)" || read_rc=1
  docker start "$cp_id" >/dev/null || { log "row 6: could not start the Control Plane again"; return 1; }
  wait_service_healthy control-plane 120 || { log "row 6: the Control Plane did not come back"; return 1; }
  (( read_rc == 0 )) || { cat "$test_dir/row6.out" >&2; log "row 6: the read with the Control Plane stopped failed"; return 1; }
  grep -q "stdout" "$test_dir/row6.out" || { cat "$test_dir/row6.out" >&2; log "row 6: no stdout with the Control Plane stopped"; return 1; }
  check_sequence "$test_dir/row6.out" 3 || { log "row 6: the lines read with the Control Plane stopped are not complete"; return 1; }
  check_prefix "$test_dir/row5.out" "$test_dir/row6.out" || { log "row 6: the read lost or repeated lines read before"; return 1; }
}

# read_metrics <lease> <out>: the metrics stream of one lease, read with the same keys as the logs.
read_metrics() {
  local lease="$1" out="$2" record
  record="$(compgen -G "$test_dir/logs-lease-*-$lease.json" | head -n 1)"
  printf '%s\n' suite-107-passphrase | "$tenantctl" logs --lease "$lease" --stream metrics --record "$record" --chain "$chain" \
    --index "$test_dir/index.json" --root "$test_dir/root.seed" --key "$test_dir/wallet.key" \
    --statement "$(cat "$test_dir/statement.path")" --pin "$test_dir/pin" --observation-keystore "$test_dir/observation.key" \
    >"$out" 2>&1
}

# metric_samples <file>: how many sample lines the metrics read printed.
metric_samples() {
  grep -cE '^[0-9]+	(cpu_ns_total|memory_bytes|egress_bytes_total)=' "$1" || true
}

row7_metrics_with_control_plane_stopped() {
  # Needs the metrics reader and the streams option (#1631), and row 2's inputs. Metrics write about 13 MB a day on each node,
  # and a grant with metrics whose limits that would use up is refused before payment: so this row's limits are 20 MB a day
  # and 40 MB in total (rows 1 to 6 carry no metrics and keep 1 MB a day and 10 MB in total). A second workload gets metrics in its
  # grant, the log Agent restarts with the metrics switch on, and the read with the Control Plane stopped must print
  # samples whose sequences only go up, and must not refuse or report a silent stream.
  local dir="$test_dir/row7" workload_id salt out lease provider cp_id read_rc=0
  mkdir -p "$dir"
  write_statement row7 || { log "row 7: could not write the key statement"; return 1; }
  workload_id="$(cat /proc/sys/kernel/random/uuid)"
  salt="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  out="$dir/submit.out"
  (
    cd "$dir"
    OPENINFRA_TENANT_LOGS_ENABLED=true "$tenantctl" submit --wallet "$test_dir/wallet.key" --chain "$chain" \
      --mailboxes "$mailbox" --image "$image" --workload-id "$workload_id" --salt-hex "$salt" \
      --cpu-millicores 100 --ram-mb 32 --storage-gb 1 --duration-blocks 300 --wait-secs 120 \
      --logs --log-key "$test_dir/wallet.key" --log-observation-key "$test_dir/observation.pub" --log-day-bytes 20000000 --log-total-bytes 40000000 \
      --log-streams stdout,stderr,metrics --log-copy "$dir/logs-grant.json" --allow-http-mailboxes >"$out" 2>&1
  ) || { cat "$out" >&2; log "row 7: submit with metrics exited non-zero"; return 1; }
  lease="$(sed -n 's/^lease: *//p' "$out" | head -n 1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; log "row 7: no lease in the output"; return 1; }
  compgen -G "$test_dir/logs-lease-*-$lease.json" >/dev/null || { log "row 7: the lease record was not saved"; return 1; }

  # The first submit and its escrow used most of the tenant's first funding.
  provider="$(sed -n 's/^provider: *//p' "$out" | head -n 1)"
  SUBSTRATE_RPC_URL="$chain" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant:suite107-row7" \
    >"$dir/fund.log" 2>&1 || { cat "$dir/fund.log" >&2; log "row 7: could not fund the tenant again"; return 1; }
  fund_lease "$lease" "$provider" "$dir/escrow.out" || return 1

  # The log Agent restarts with the metrics switch on; the sampler reads once a minute.
  stop_log_agent || { log "row 7: the log Agent did not stop"; return 1; }
  OPENINFRA_TENANT_METRICS_ENABLED=true launch_log_agent \
    || { log "row 7: the log Agent did not restart with metrics"; return 1; }
  wait_until 300 3 "the metrics Agent to have its heartbeat accepted" \
    bash -c "grep -q 'heartbeat accepted' '$log_dir/start.log'" \
    || { tail -n 80 "$log_dir/start.log" >&2 || true; log "row 7: the metrics Agent did not join"; return 1; }

  # Four samples: about three minutes after the Agent's first sample. Read with the Control Plane up first.
  local waited=0
  while true; do
    read_metrics "$lease" "$dir/up.out" && (( $(metric_samples "$dir/up.out") >= 4 )) && break
    (( waited < 240 )) || { cat "$dir/up.out" >&2; log "row 7: fewer than 4 metric samples read within 240s"; return 1; }
    sleep 10
    waited=$((waited + 10))
  done

  cp_id="$(service_container_id control-plane)"
  [[ -n "$cp_id" ]] || { log "row 7: no Control Plane container to stop"; return 1; }
  register_cleanup "docker start '$cp_id' >/dev/null 2>&1 || true"
  docker stop "$cp_id" >/dev/null || { log "row 7: could not stop the Control Plane"; return 1; }
  read_metrics "$lease" "$dir/down.out" || read_rc=1
  docker start "$cp_id" >/dev/null || { log "row 7: could not start the Control Plane again"; return 1; }
  wait_service_healthy control-plane 120 || { log "row 7: the Control Plane did not come back"; return 1; }
  (( read_rc == 0 )) || { cat "$dir/down.out" >&2; log "row 7: the metrics read with the Control Plane stopped failed"; return 1; }

  if grep -q 'malformed' "$dir/down.out"; then cat "$dir/down.out" >&2; log "row 7: a metrics record was refused"; return 1; fi
  if grep -q 'gone silent' "$dir/down.out"; then cat "$dir/down.out" >&2; log "row 7: the metrics stream went silent"; return 1; fi
  grep -q 'storage, ingress and GPU: not available' "$dir/down.out" \
    || { cat "$dir/down.out" >&2; log "row 7: the unsampled counters are not reported"; return 1; }
  (( $(metric_samples "$dir/down.out") >= $(metric_samples "$dir/up.out") )) \
    || { log "row 7: the samples read with the Control Plane stopped are fewer than before"; return 1; }
  grep -qE '^[0-9]+	cpu_ns_total=' "$dir/down.out" && grep -qE '^[0-9]+	egress_bytes_total=' "$dir/down.out" \
    || { cat "$dir/down.out" >&2; log "row 7: no cpu or egress sample with the Control Plane stopped"; return 1; }
  # The sequences of the metric lines only go up: none repeated, none out of order.
  awk -F'\t' 'BEGIN { last = -1 } /^[0-9]+\t/ { if ($1+0 <= last) bad=1; last=$1+0 } END { exit bad }' "$dir/down.out" \
    || { cat "$dir/down.out" >&2; log "row 7: the metric sequences do not go up"; return 1; }
  # Every sample read before the stop is still there after it.
  awk -F'\t' 'NR==FNR && /^[0-9]+\t/ { seen[$1]=1; next } /^[0-9]+\t/ && !($1 in seen) { exit 1 }' "$dir/up.out" "$dir/down.out" \
    || { log "row 7: a sample read before the stop is missing from the read after it"; return 1; }
  # The load is the workload's own: the writer prints a line each second, so its CPU counter must move. A stream of
  # zeros, or a counter that never moves, fails here. Memory, when the engine reports it, must be held (above zero).
  local -a cpu_values
  mapfile -t cpu_values < <(awk -F'\t' '/cpu_ns_total=/ { split($2, a, "[= ]"); print a[2] }' "$dir/down.out")
  (( ${#cpu_values[@]} >= 2 )) || { cat "$dir/down.out" >&2; log "row 7: fewer than two CPU samples"; return 1; }
  local cpu_first="${cpu_values[0]}" cpu_last="${cpu_values[${#cpu_values[@]}-1]}"
  (( cpu_last > cpu_first && cpu_last > 0 )) \
    || { cat "$dir/down.out" >&2; log "row 7: the CPU counter did not move under the workload ($cpu_first to $cpu_last)"; return 1; }
  if grep -qE '^[0-9]+	memory_bytes=' "$dir/down.out"; then
    awk -F'\t' '/memory_bytes=/ { split($2, a, "[= ]"); if (a[2]+0 <= 0) bad=1 } END { exit bad }' "$dir/down.out" \
      || { cat "$dir/down.out" >&2; log "row 7: a memory sample is zero while the workload runs"; return 1; }
  fi
  log "row 7: $(metric_samples "$dir/up.out") samples with the Control Plane up, $(metric_samples "$dir/down.out") with it stopped; CPU $cpu_first to $cpu_last"
}

row "row 1" row1_submit_with_logs
row "row 2" row2_read_logs
row "row 3" row3_storage_node_down
row "row 4" row4_agent_restart
row "row 5" row5_key_rotation
row "row 6" row6_read_with_control_plane_stopped
row "row 7" row7_metrics_with_control_plane_stopped

log "passed: ${passed[*]:-none}"
log "not run: ${skipped[*]:-none}"
log "failed: ${failed[*]:-none}"
if (( ${#failed[@]} > 0 )); then
  fail "suite 107: rows failed: ${failed[*]}"
fi
log "Suite 107 passed every row"
