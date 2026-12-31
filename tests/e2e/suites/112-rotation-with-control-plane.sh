#!/usr/bin/env bash
# Suite 112: a provider that has a Control Plane can rotate its key (ADR-049 Amendment 6).
#
# First half. A pull-mode Agent joins through the Control Plane, runs a tenant's
# workload, and then rotates its key while the Control Plane is up:
#   1. the Agent joins, publishes its offer and encryption key, and runs workload A;
#   2. the Agent is stopped and its state folder is copied as it was before the
#      rotation (the old key and the old certificate);
#   3. `agent-cli rotate-key` runs with the Control Plane up and reports the new key; the
#      ML-DSA seed is replaced with it, and the old composite public key is kept;
#   4. the Agent starts again, joins again by itself, and its heartbeat is accepted;
#   5. workload A is still running: its lease is still followed;
#   6. a new workload B is accepted and runs from its sealed spec;
#   7. the old states are refused, each for its own reason:
#      - the folder as it was before the rotation (the old key and the old certificate)
#        is refused by the Control Plane for its certificate ("issued before a key
#        rotation"), and its join with the old key fails with the chain's refusal;
#      - the old key with the certificate the Agent stored after the rotation is refused
#        for its heartbeat: the Control Plane checks the certificate first, which it
#        accepts here, then the signature, which the replaced key fails ("invalid
#        heartbeat signature").
#      Each copy reads only its own folder: the copy's state_path is rewritten to the
#      copy, and nothing in its configuration names the live folder.
#
#   8. usage is billed after the rotation: the old lease's escrow is charged again, the
#      new lease is charged, and the Agent's signed usage for the new workload is worth
#      a charge (the same reading as suite 70's row 1).
#
# Not yet in this suite: the logs of a lease read back, and an Agent off longer than
# its certificate's life coming back (that needs a short certificate life for this
# test only, which the Control Plane does not have yet).
#
# Precondition: the full Compose stack is up (`make dev-up`). About 25 minutes.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy provider-agent
ensure_shared_binaries
ensure_chainverify_tool

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:$(e2e_port BLOCKCHAIN_RPC_PORT 9944)}"

# The delivery runtime must be the pair tenantctl encodes against (as in suite 70).
tenant_spec_version="$(grep -oE 'SupportedSpecVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
tenant_tx_version="$(grep -oE 'SupportedTransactionVersion\s*=\s*[0-9]+' "$repo_root/control-plane/pkg/tenantclient/runtime_version_generated.go" | grep -oE '[0-9]+')"
chain_version_json="$(curl -s -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"state_getRuntimeVersion","params":[]}' "$chain_rpc")"
chain_spec_version="$(grep -oE '"specVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
chain_tx_version="$(grep -oE '"transactionVersion":[0-9]+' <<<"$chain_version_json" | grep -oE '[0-9]+')"
if [[ "$chain_spec_version" != "$tenant_spec_version" || "$chain_tx_version" != "$tenant_tx_version" ]]; then
  fail "the chain's runtime version (spec=$chain_spec_version tx=$chain_tx_version) is not the pair tenantctl encodes against (spec=$tenant_spec_version tx=$tenant_tx_version)"
fi
log "runtime version gate passed (spec=$chain_spec_version tx=$chain_tx_version)"

# The tools: mailbox and tenantctl, built as in suite 70.
if [[ ! -x "${E2E_BIN_DIR:-}/mailbox" || ! -x "${E2E_BIN_DIR:-}/tenantctl" ]]; then
  if [[ -z "${E2E_BIN_DIR:-}" ]]; then
    E2E_BIN_DIR="$(mktemp -d)"
    export E2E_BIN_DIR
    register_cleanup "rm -rf \"$E2E_BIN_DIR\""
  fi
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )
fi

# killchain reads the escrow and fetches the usage for the billing check after the rotation (as suite 70 builds it).
if [[ ! -x "$E2E_BIN_DIR/killchain" ]]; then
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/killchain" ./cmd/killchain ) || fail "could not build cmd/killchain"
fi

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# Every always-on Compose provider is stopped, so the suite's Agent is the only candidate (as in suite 70).
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  svc_provider_id="$(psql_exec "SELECT provider_id FROM providers WHERE agent_endpoint='https://${svc}:50052' ORDER BY registered_at DESC LIMIT 1;" | tr -d '[:space:]' || true)"
  if [[ "$svc_provider_id" =~ ^[0-9a-f]{64}$ ]]; then
    wait_until 120 5 "provider $svc's heartbeat TTL expires" heartbeat_ttl_expired "$svc_provider_id" \
      || fail "provider $svc's heartbeat never expired after stop"
  fi
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/$(e2e_port BLOCKCHAIN_P2P_PORT 30333)/p2p/$peer_id" \
  || fail "chain spec export failed"

mailbox_port=$((28112 + ${OPENINFRA_PORT_OFFSET:-0}))
mailbox_log="$test_dir/mailbox.log"
( "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
  >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
mailbox_ready=0
for _ in $(seq 1 15); do
  if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${mailbox_port}/envelopes/1" | grep -qE '404|400'; then
    mailbox_ready=1
    break
  fi
  sleep 1
done
[[ "$mailbox_ready" == "1" ]] || fail "the mailbox never answered (see $mailbox_log)"

# -- 1. the joined Agent ------------------------------------------------------

agent_dir="$(mktemp -d)"
agent_port=$((50180 + ${OPENINFRA_PORT_OFFSET:-0}))
zone_112="e2e-112-$(date +%s)-$RANDOM"
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_112" E2E_AGENT_ENROLL=1 E2E_AGENT_QUICK_STATEMENTS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" "http://127.0.0.1:${mailbox_port}")" \
  || fail "the Agent did not join and start"
log "the Agent joined through the Control Plane as $provider_id"

wait_until 120 2 "the Agent's encryption key publication" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the Agent never published its encryption key (see $agent_dir/start.log)"

agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "could not derive the Agent's chain account"
[[ "$agent_chain_account" =~ ^[0-9a-f]{64}$ ]] || fail "the Agent's chain account is not 64-hex: '$agent_chain_account'"
wait_until_reporting 180 5 "the Agent's on-chain resource offer" --fatal 3 -- \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_chain_account" \
  || fail "the Agent's on-chain resource offer never landed (account $agent_chain_account)"

docker pull -q registry.k8s.io/pause:3.9 >/dev/null
image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"

# submit_workload <seed file> <workload id> <output file>: submits, checks the lease is on this Agent and its spec was
# delivered, then funds its escrow. Sets last_lease.
submit_workload() {
  local seed="$1" wid="$2" out="$3" account
  if [[ ! -s "$seed" ]]; then
    (umask 077 && head -c 32 /dev/urandom >"$seed")
  fi
  account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$seed")" || fail "tenantctl account failed for $wid"
  SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
    "$account:suite112-$wid" >/dev/null || fail "could not fund the tenant of $wid"
  "$E2E_BIN_DIR/tenantctl" submit --wallet "$seed" --chain "$chain_rpc" \
    --mailboxes "http://127.0.0.1:${mailbox_port}" \
    --image "$image_ref" --workload-id "$wid" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_112" --duration-blocks 20000 --wait-secs 120 >"$out" 2>&1 \
    || { cat "$out" >&2; fail "the submission of $wid failed"; }
  last_lease="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  [[ "$last_lease" =~ ^[0-9]+$ ]] || fail "no lease id for $wid (see $out)"
  grep -qE "^provider: *$agent_chain_account\$" "$out" && grep -q "delivery:.*HTTP 200" "$out" \
    || { cat "$out" >&2; fail "the lease of $wid is not on this Agent, or its spec was not delivered"; }
  "$E2E_BIN_DIR/tenantctl" escrow fund --wallet "$seed" --chain "$chain_rpc" \
    --lease "$last_lease" --provider "$agent_chain_account" --max-charge 600 \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 \
    --yes >"$out.escrow" 2>&1 || { cat "$out.escrow" >&2; fail "the escrow of $wid could not be funded"; }
}

# A chain-submitted workload has no row in the Control Plane's workloads table, so its state is read
# from this Agent's own heartbeat: the workloads it counts against its maximum (as suite 10 does).
runs_on_agent() {
  agent_active_workloads "$provider_id" 2>/dev/null | grep -qxF "$1"
}

# Waits until the Agent's own log shows the workload deployed from its sealed spec, and the Agent counts it.
wait_running() {
  local wid="$1" log_file="$2"
  wait_until 240 3 "workload $wid to deploy from its sealed spec" \
    bash -c "grep 'pull-path deploy succeeded from a verified tenant-signed spec' '$log_file' | grep -qF '$wid'" \
    || fail "workload $wid did not deploy (see $log_file)"
  wait_until 120 3 "workload $wid to be held by this Agent as RUNNING" runs_on_agent "$wid" \
    || fail "workload $wid is not held by this Agent (heartbeat: $(agent_active_workloads "$provider_id" 2>&1 | tr '\n' ' '))"
}

seed_a="$test_dir/tenant-a.key"
wid_a="$(uuidgen)"
submit_workload "$seed_a" "$wid_a" "$test_dir/submit-a.out"
lease_a="$last_lease"
wait_running "$wid_a" "$agent_dir/start.log"
log "before the rotation: workload $wid_a runs on lease $lease_a"

# -- 2. the old state, kept -----------------------------------------------------

old_pid="$(cat "$agent_dir/agent.pid")"
kill "$old_pid" || fail "could not stop the Agent before the rotation"
wait_until 60 1 "the Agent to exit" bash -c "! kill -0 $old_pid 2>/dev/null || grep -q '^State:.Z' /proc/$old_pid/status" \
  || fail "the Agent did not exit"
old_dir="$test_dir/agent-before-rotation"
cp -a "$agent_dir" "$old_dir" || fail "could not keep the state folder from before the rotation"
cp "$agent_dir/start.log" "$agent_dir/start-before-rotation.log"

# point_copy_at_itself <folder>: a copied folder reads its own state. The Agent's config.yaml names state_path as an absolute
# path into the live folder, so a copy left as it is would read the live state (and its new certificate). The sed is checked,
# and the copy's configuration must name no path in the live folder. Other absolute paths there (the chain spec, the dev
# certificates) are shared read-only inputs outside the folder, and the rest are relative to the folder the Agent runs in.
point_copy_at_itself() {
  local dir="$1"
  sed -i "s|^  state_path: .*|  state_path: ${dir}/.openinfra-state|" "$dir/config.yaml"
  grep -q "^  state_path: ${dir}/.openinfra-state\$" "$dir/config.yaml" \
    || fail "the copy $dir: its state_path was not set to its own folder"
  if grep -qF "$agent_dir" "$dir/config.yaml"; then
    fail "the copy $dir: its config.yaml still names the live folder: $(grep -F "$agent_dir" "$dir/config.yaml")"
  fi
}
point_copy_at_itself "$old_dir"
# The library exports the shared dev client identity at its top level, and the enrolling join unset it only in its own
# subshell. So every later start and join here would present that identity, and an enrolled Agent with TLS_CERT_FILE set
# presents its old stored leaf and never rejoins (run 51719716014). The restarts below run as the first join did: no
# shared identity, the stored certificate is the Agent's.
unset TLS_CERT_FILE TLS_KEY_FILE

# -- 3. the rotation, with the Control Plane up ------------------------------------

SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$agent_chain_account:suite112-rotation" >/dev/null || fail "could not top up the provider's account"
rotate_out="$(cd "$agent_dir" && env -u OPENINFRA_AGENT_PORTAL_KEYS_FILE "$E2E_BIN_DIR/agent-cli" rotate-key 2>&1)" \
  || fail "agent-cli rotate-key failed with the Control Plane up: $rotate_out"
grep -q "^Rotated: the provider account $agent_chain_account is now signed for by the key " <<<"$rotate_out" \
  || fail "rotate-key did not report a new key for $agent_chain_account: $rotate_out"
log "$rotate_out"
[[ -s "$agent_dir/identity.key.mldsa" ]] || fail "the Agent has no ML-DSA seed after the rotation"
! cmp -s "$old_dir/identity.key.mldsa" "$agent_dir/identity.key.mldsa" \
  || fail "the rotation kept the ML-DSA seed"
[[ "$(wc -l <"$agent_dir/identity.key.composite.history")" -eq 1 ]] \
  || fail "the replaced composite public key is not in identity.key.composite.history"
log "the ML-DSA seed is new, and the replaced composite public key is kept"

# -- 4. the restart: join again by itself -------------------------------------------

launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "the Agent did not start after the rotation"
wait_until 300 3 "the Agent to join again by itself and have its heartbeat accepted" \
  bash -c "grep -q 'joining again' '$agent_dir/start.log' && grep -q 'heartbeat accepted' '$agent_dir/start.log'" \
  || { echo "the rotated Agent's log, join and heartbeat lines:" >&2
       grep -iE 'join|heartbeat|refus|reject|error|warn|key|certificate' "$agent_dir/start.log" | tail -n 60 >&2 || true
       echo "the rotated Agent's log, last 120 lines:" >&2
       tail -n 120 "$agent_dir/start.log" >&2 || true
       fail "the rotated Agent did not join again and get a heartbeat accepted (see $agent_dir/start.log)"; }
log "the rotated Agent joined again by itself and its heartbeat is accepted"

# -- 5. the lease from before the rotation is still followed ------------------------

runs_on_agent "$wid_a" || fail "workload $wid_a is no longer held by this Agent after the rotation"
log "workload $wid_a is still RUNNING on lease $lease_a after the rotation"

# -- 6. a new deploy after the rotation ---------------------------------------------

seed_b="$test_dir/tenant-b.key"
wid_b="$(uuidgen)"
submit_workload "$seed_b" "$wid_b" "$test_dir/submit-b.out"
lease_b="$last_lease"
wait_running "$wid_b" "$agent_dir/start.log"
log "after the rotation: a new workload $wid_b runs on lease $lease_b"

# -- 6b. usage billed after the rotation ----------------------------------------------

# "<state> <charged>" of a lease's escrow on the finalized head (as in suite 70).
escrow_of() { "$E2E_BIN_DIR/killchain" escrow-charged -rpc "$chain_rpc" -lease "$1"; }
# The escrow is Funded and charged above $2 (a figure read before the wait).
charged_above() {
  local lease="$1" floor="$2" state charged
  read -r state charged < <(escrow_of "$lease" 2>/dev/null) || return 1
  [[ "$state" == "Funded" && "$charged" -gt "$floor" ]]
}

# shellcheck source=tests/e2e/lib/k67_results.sh
. "$repo_root/tests/e2e/lib/k67_results.sh"

read -r _ billed_a < <(escrow_of "$lease_a") || fail "could not read the escrow of lease $lease_a before the billing check"
wait_until 300 5 "lease $lease_a (from before the rotation) to be charged again" charged_above "$lease_a" "$billed_a"   || { tail -30 "$agent_dir/start.log" >&2 || true; fail "lease $lease_a was not charged after the rotation (escrow: $(escrow_of "$lease_a" 2>&1 || true))"; }
log "after the rotation: lease $lease_a was charged again (escrow: $(escrow_of "$lease_a"))"

wait_until 300 5 "lease $lease_b (from after the rotation) to be charged" charged_above "$lease_b" 0   || { tail -30 "$agent_dir/start.log" >&2 || true; fail "lease $lease_b was not charged (escrow: $(escrow_of "$lease_b" 2>&1 || true))"; }
log "after the rotation: lease $lease_b was charged (escrow: $(escrow_of "$lease_b"))"

certs="$repo_root/deployments/local/certs"
usage_b_reached() {
  "$E2E_BIN_DIR/killchain" fetch-usage -rpc "$chain_rpc" -agent "https://127.0.0.1:${agent_port}" -provider "$agent_chain_account" \
    -workload "$wid_b" -cert "$certs/client.crt" -client-key "$certs/client.key" -ca "$certs/ca.crt" \
    -summary "$test_dir/usage-b.json" >"$test_dir/usage-b.out" 2>&1 || { echo "fetch-usage exit $?" >>"$test_dir/usage-b.out"; return 1; }
  local charge
  charge="$(summary_charge "$test_dir/usage-b.json")"
  [[ -n "$charge" ]] && (( charge >= 20 ))
}
wait_until 240 5 "the Agent's signed usage for $wid_b to be worth 20" usage_b_reached \
  || { echo "fetch-usage output (exit status last):" >&2; cat "$test_dir/usage-b.out" >&2 || true
       echo "the rotated Agent's usage and statement lines:" >&2
       grep -iE "usage|statement|summary|metering" "$agent_dir/start.log" | tail -n 40 >&2 || true
       fail "the Agent's signed usage for $wid_b, after the rotation, never reached 20"; }
log "after the rotation: the Agent signed a usage worth $(summary_charge "$test_dir/usage-b.json") for $wid_b"

# -- 7. the old states are refused ------------------------------------------------

kill "$(cat "$agent_dir/agent.pid")" 2>/dev/null || true
wait_until 60 1 "the rotated Agent to exit" bash -c "! kill -0 \$(cat '$agent_dir/agent.pid') 2>/dev/null" \
  || fail "the rotated Agent did not exit before the old state is tried"

# The second old state: the old key with the certificate the Agent stored after the rotation (the live state). Copied now,
# while the live folder is stopped and before the old folder has run anything.
mixed_dir="$test_dir/agent-old-key-new-certificate"
cp -a "$old_dir" "$mixed_dir" || fail "could not copy the old folder for the old key with the new certificate"
rm -rf "$mixed_dir/.openinfra-state"
cp -a "$agent_dir/.openinfra-state" "$mixed_dir/.openinfra-state" \
  || fail "could not copy the live state for the old key with the new certificate"
point_copy_at_itself "$mixed_dir"

if (cd "$old_dir" && timeout 150 "$E2E_BIN_DIR/agent-cli" join >"$test_dir/old-join.out" 2>&1); then
  fail "a join with the old key was accepted after the rotation: $(cat "$test_dir/old-join.out")"
fi
# Only the chain's refusal for a replaced key counts: a timeout, a locked state folder or a missing setting fails the join too.
# The text is the one the join reads from the chain (read_join_rotations in agent-cli).
old_join_refusal="this key is not the key in force of the account on the chain"
if ! grep -q "$old_join_refusal" "$test_dir/old-join.out"; then
  echo "the old key's join output:" >&2
  tail -n 40 "$test_dir/old-join.out" >&2 || true
  fail "a join with the old key failed, but not with the chain's refusal for a replaced key"
fi
log "a join with the old key is refused after the rotation: $(grep -m1 "$old_join_refusal" "$test_dir/old-join.out" | cut -c1-200)"

launch_agent "$old_dir" "$old_dir/agent.pid" || fail "the old folder did not start for the refusal check"
# The folder as it was before the rotation holds the old certificate. The Control Plane refuses a certificate issued before
# a key rotation (its recorded counter is not the provider's present one) and asks the Agent to join again, so this text
# comes from the certificate check. The check runs before the signature check.
old_certificate_refusal="this certificate was issued before a key rotation"
wait_until 150 3 "the old folder's certificate to be refused" \
  grep -q "$old_certificate_refusal" "$old_dir/start.log" \
  || { echo "the old folder's log, last 60 lines:" >&2; tail -n 60 "$old_dir/start.log" >&2 || true
       fail "the old folder's certificate was not refused as issued before the rotation (see $old_dir/start.log)"; }
if grep -q "heartbeat accepted" "$old_dir/start.log"; then
  fail "the old folder's heartbeat was accepted after the rotation (see $old_dir/start.log)"
fi
kill "$(cat "$old_dir/agent.pid")" 2>/dev/null || true
log "the old folder's certificate is refused after the rotation: $old_certificate_refusal"

launch_agent "$mixed_dir" "$mixed_dir/agent.pid" || fail "the old key with the new certificate did not start for the refusal check"
# Here the certificate is the new one, so the certificate check passes, and the heartbeat, signed by the replaced key, fails
# the signature check: "invalid heartbeat signature". The certificate refusal must not appear, or the signature is not what
# is being tested.
old_key_refusal="invalid heartbeat signature"
wait_until 150 3 "the old key with the new certificate to be refused by its heartbeat" \
  grep -q "$old_key_refusal" "$mixed_dir/start.log" \
  || { echo "the old key with the new certificate, log, last 60 lines:" >&2; tail -n 60 "$mixed_dir/start.log" >&2 || true
       fail "the old key with the new certificate was not refused by its heartbeat (see $mixed_dir/start.log)"; }
if grep -q "$old_certificate_refusal" "$mixed_dir/start.log"; then
  fail "the new certificate was refused as issued before the rotation, so this case does not test the signature (see $mixed_dir/start.log)"
fi
if grep -q "heartbeat accepted" "$mixed_dir/start.log"; then
  fail "the old key with the new certificate had its heartbeat accepted after the rotation (see $mixed_dir/start.log)"
fi
kill "$(cat "$mixed_dir/agent.pid")" 2>/dev/null || true
log "the old key with the new certificate is refused by its heartbeat: $old_key_refusal"

log "suite 112 passed: the rotation with the Control Plane up, the join again, the lease followed, a new deploy, usage billed after the rotation, and the old key and the old certificate refused"
