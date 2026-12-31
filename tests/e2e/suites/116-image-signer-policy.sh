#!/usr/bin/env bash
# Suite 116: ADR-052 amendment 2, stage 2 (signer policy), on the native stack.
#
# An enforcing pull Agent publishes its signer statement to three mailboxes. A tenant that names its
# image key as the signer gets a lease through tenantctl, which reads the statement from every mailbox
# and accepts on a majority. Rows:
#   A. all three mailboxes up: the signed policy lease deploys;
#   B. one mailbox stopped: the policy is still accepted (two of three), and the stopped one is named;
#   C. the policy names a signer that is not the tenant's key: refused before payment, no lease;
#   D. the provider is not registered on this chain: refused before payment, no lease.
# Not covered here: the Agent's own refusals for a spec without a valid signature (unit tests in
# agent-api), a provider that does not enforce (needs a second Agent), and the stop refund.
#
# Needs the Compose stack (`make dev-up`) and the native replay recipe; not in CI.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

# Any failing row prints the Agent's WARN and ERROR lines and its delivery and deploy lines first.
eval "orig_$(declare -f fail)"
fail() {
  if [[ -n "${agent_dir:-}" && -f "$agent_dir/start.log" ]]; then
    echo "agent lines (WARN, ERROR, delivery, deploy) from $agent_dir/start.log:" >&2
    grep -iE 'WARN|ERROR|pull watcher|delivery|refus|deploy' "$agent_dir/start.log" | tail -n 120 >&2 || true
  fi
  orig_fail "$@"
}

MAX_CHARGE=300
ensure_shared_binaries
require_stack_up postgres redis blockchain-node control-plane

chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
log "building tenantctl and the mailbox"
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl
go build -C "$repo_root/control-plane" -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox
tenantctl="$E2E_BIN_DIR/tenantctl"
# The same tool, built with the suite-only tag that skips the pre-payment signer check (rows F and G).
# A normal build never has it; only this suite passes the tag.
go build -C "$repo_root/control-plane" -tags e2e_no_signer_precheck -o "$E2E_BIN_DIR/tenantctl-nocheck" ./cmd/tenantctl
nocheck="$E2E_BIN_DIR/tenantctl-nocheck"
ensure_chainverify_tool

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# The Compose providers step aside, so the one pull Agent is the only candidate.
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
fi

# --- a local registry with busybox (the shared digest of lib/common.sh, three registries) -------
registry_port=5058
registry_name="suite116-registry-$$"
docker run -d --rm --name "$registry_name" -p "127.0.0.1:${registry_port}:5000" registry:2 >/dev/null \
  || fail "could not start the local registry on port $registry_port"
register_cleanup "docker rm -f $registry_name >/dev/null 2>&1 || true"
for _ in $(seq 1 30); do
  curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${registry_port}/v2/" | grep -q 200 && break
  sleep 1
done
busybox_digest="sha256:5cec3fc171c87218698e85a52af7087de727372aae264a787b8112901a5b0092"
busybox_source=""
for repository in public.ecr.aws/docker/library/busybox mirror.gcr.io/library/busybox docker.io/library/busybox; do
  if output="$(docker pull -q "$repository@$busybox_digest" 2>&1)"; then busybox_source="$repository@$busybox_digest"; break; fi
  echo "busybox: $repository refused the pull: $(tail -n 1 <<<"$output")" >&2
done
[[ -n "$busybox_source" ]] || fail "no registry gave busybox (not a product fault)"
docker tag "$busybox_source" "127.0.0.1:${registry_port}/suite116/busybox:shared" || fail "could not tag busybox"
# busybox's own command exits at once, so the workload gets a derived image whose command keeps it running:
# the row can then check that the signed container is RUNNING, not only that it was started.
sleeper_ref="127.0.0.1:${registry_port}/suite116/sleeper:shared"
docker build -q -t "$sleeper_ref" - >/dev/null <<EOF_DOCKERFILE || fail "could not build the sleeping workload image"
FROM ${busybox_source}
CMD ["sleep", "3600"]
EOF_DOCKERFILE
push_out="$(docker push "$sleeper_ref" 2>&1)" || { printf '%s\n' "$push_out" >&2; fail "could not push the sleeping workload image"; }
digest="$(printf '%s\n' "$push_out" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | head -1)"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { printf '%s\n' "$push_out" >&2; fail "no digest from the push"; }
image="127.0.0.1:${registry_port}/suite116/sleeper@${digest}"
log "the workload image is $image"

# --- the tenant's image key; its signer key id is the BLAKE2b-256 of the composite public key ----
image_key="$test_dir/image.key"
key_out="$("$tenantctl" image-key new --out "$image_key")" || fail "tenantctl image-key new failed"
tenant_pub="$(sed -n 's/^publisher_public_key: //p' <<<"$key_out")"
[[ "$tenant_pub" =~ ^[0-9a-f]{3968}$ ]] || fail "no publisher public key from image-key new"
tenant_key_id="$(python3 -c "import hashlib,sys; print(hashlib.blake2b(bytes.fromhex(sys.argv[1]), digest_size=32).hexdigest())" "$tenant_pub")"
wrong_key_id="$(printf '%064d' 0)"

# --- three mailboxes with endpoint records and signer statements ---------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
declare -a mailbox_ports=(28116 28117 28118)
declare -a mailbox_pids=()
for port in "${mailbox_ports[@]}"; do
  "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${port}" --max-leases 64 --sweep-secs 10 \
    --endpoint-records --signer-statements --endpoint-warmup 10s \
    >"$test_dir/mailbox-$port.log" 2>&1 &
  mailbox_pids+=("$!")
  register_cleanup "kill ${mailbox_pids[-1]} >/dev/null 2>&1 || true; wait ${mailbox_pids[-1]} 2>/dev/null || true"
done
for port in "${mailbox_ports[@]}"; do
  ready=0
  for _ in $(seq 1 15); do
    if curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/envelopes/1" | grep -qE '404|400'; then ready=1; break; fi
    sleep 1
  done
  [[ "$ready" == "1" ]] || fail "mailbox $port never answered (see $test_dir/mailbox-$port.log)"
done
mailbox_csv="$(IFS=,; for p in "${mailbox_ports[@]}"; do printf 'http://127.0.0.1:%s\n' "$p"; done | paste -sd, -)"
mailbox_pid_a="${mailbox_pids[0]}"

# --- the tenant: a throwaway wallet, funded ------------------------------------------------------
tenant_seed="$test_dir/tenant.key"
head -c 32 /dev/urandom >"$tenant_seed"
chmod 600 "$tenant_seed"
tenant_account="$("$tenantctl" account --wallet "$tenant_seed")" || fail "tenantctl account failed"
[[ "$tenant_account" =~ ^[0-9a-f]{64}$ ]] || fail "no tenant account"
# The rows hold three escrows of MAX_CHARGE at once, and each order needs its highest fee (211 units) and its
# deposit free at signing, so the default funding is too small.
FUND_AMOUNT=5000 SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$tenant_account:suite116-tenant" >/dev/null 2>&1 \
  || fail "fund-dev-providers.sh failed for the tenant"

# --- the enforcing pull Agent, naming all three mailboxes ----------------------------------------
agent_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$agent_dir\""
agent_port=50316
zone_116="e2e-116-$(date +%s)-$RANDOM"
unset OPENINFRA_AGENT_IMAGE_SIGNATURE_REPORT
export OPENINFRA_AGENT_IMAGE_SIGNATURE_ENFORCE=true
# The Agent publishes its signer statement to the mailboxes named here (the same variables suite 95 sets).
export AGENT_ENDPOINT_MAILBOXES="$mailbox_csv" AGENT_ALLOW_HTTP_MAILBOXES=true
provider_id="$(E2E_AGENT_PAYMENT=1 E2E_AGENT_MIN_FUNDED_SECS=1 E2E_AGENT_ZONE="$zone_116" E2E_AGENT_ALLOW_NON_PUBLIC_LOCATORS=1 \
  start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" "pull" \
  "$mailbox_csv")" || fail "enforcing pull agent failed to join/start"
wait_until 120 2 "the pull Agent's encryption key" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "the pull Agent never published its encryption key"
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "no account for the pull Agent"
wait_until 180 5 "the pull Agent's on-chain resource offer" \
  "$E2E_BIN_DIR/chainverify" offer --rpc "$chain_rpc" --account "$agent_account" \
  || fail "the pull Agent has no on-chain offer for account $agent_account"
if ! wait_until 240 5 "the signer statement to be published" \
  grep -q "signer statements: published while this provider enforces image signers" "$agent_dir/start.log"; then
  grep -iE "signer|endpoint|mailbox|ERROR|WARN" "$agent_dir/start.log" | tail -40 >&2
  fail "the enforcing Agent never published its signer statement (see $agent_dir/start.log)"
fi
log "the enforcing pull Agent is up with account $agent_account"

# --- tenantctl submit with a signer policy; prints the lease, or refuses before payment ----------
policy_args() {
  # $1: the signer key id; $2: the provider account; $3: the mailbox list
  printf '%s\n' --signer-mode any --signer-key-ids "$1" --provider-account "$2" --signer-statement-mailboxes "$3"
}
# --mailboxes (the delivery of the spec, ADR-045 §4) takes one or two locators. The signer statement is read
# from all three mailboxes, so delivery names two of them: the first two while all three are up (row A), then
# the two that are still up once the first is stopped (row B onward).
delivery_csv="http://127.0.0.1:${mailbox_ports[0]},http://127.0.0.1:${mailbox_ports[1]}"
submit_policy() {
  # $1: label, $2: signer key id, $3: provider account, $4: mailbox list; prints the lease id on success
  local label="$1" out status lease
  out="$test_dir/submit-$label.out"
  set +e
  mapfile -t policy < <(policy_args "$2" "$3" "$4")
  "${submit_tool:-$tenantctl}" submit --wallet "$tenant_seed" --chain "$chain_rpc" --mailboxes "$delivery_csv" \
    --image "$image" --image-key "$image_key" "${policy[@]}" \
    --workload-id "$(uuidgen)" --cpu-millicores 500 --ram-mb 128 --storage-gb 1 \
    --zone "$zone_116" --duration-blocks 20000 >"$out" 2>&1
  status=$?
  set -e
  if (( status != 0 )); then
    echo "submit $label refused: $(tail -n 3 "$out")" >&2
    echo "refused:$label"
    return 1
  fi
  lease="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  [[ "$lease" =~ ^[0-9]+$ ]] || { cat "$out" >&2; fail "submit ($label) reported no lease"; }
  echo "$lease"
}
fund_lease() {
  local lease="$1" provider="$2" label="$3"
  "$tenantctl" escrow fund --wallet "$tenant_seed" --chain "$chain_rpc" --lease "$lease" \
    --provider "$provider" --max-charge "$MAX_CHARGE" \
    --price-cpu 1 --price-ram 1 --price-storage 0 --price-network 0 --schema 1 \
    --cpu-millicores 500 --ram-mb 128 --storage-gb 1 --network-mb-per-second 0 --yes \
    >"$test_dir/escrow-$label.out" 2>&1 || { cat "$test_dir/escrow-$label.out" >&2; fail "escrow fund ($label) failed"; }
}

# A workload submitted on chain has no row in the Control Plane's workloads table: its container is read.
# The Agent labels each workload's container openinfra.workload_id=<id>; the container name is random.
container_runs() { [[ -n "$1" && -n "$(docker ps --filter "label=openinfra.workload_id=$1" --filter status=running --format '{{.ID}}')" ]]; }

# Row A: all three up. The first attempts are refused until the statements have reached the
# mailboxes, which is itself before payment; retry until one is accepted.
lease_a=""
for _ in $(seq 1 40); do
  if lease_a="$(submit_policy A "$tenant_key_id" "$agent_account" "$mailbox_csv")"; then break; fi
  # Retry only while a statement is not yet visible at the mailboxes; any other refusal is a finding.
  if ! grep -qE 'not a statement|no mailbox returned a valid statement|did not answer' "$test_dir/submit-A.out"; then
    echo "row A: refused for a reason other than a statement not yet visible:" >&2
    tail -n 20 "$test_dir/submit-A.out" >&2
    fail "row A: the tool refused the signed order"
  fi
  sleep 6
done
if ! [[ "$lease_a" =~ ^[0-9]+$ ]]; then
  echo "row A: the last refusal from the tool:" >&2; tail -n 20 "$test_dir/submit-A.out" >&2 || true
  for f in "$test_dir"/mailbox-*.log; do echo "row A: $f:" >&2; grep -iE "statement|signer|admit|refus|warn|error" "$f" | tail -n 15 >&2 || true; done
  grep -iE "signer|statement" "$agent_dir/start.log" | tail -n 10 >&2 || true
  fail "row A: the signed policy lease was never accepted"
fi
workload_a="$(sed -n 's/^workload_id: *//p' "$test_dir/submit-A.out" | head -1 | tr -d '[:space:]')"
if grep -q "did not answer" "$test_dir/submit-A.out"; then fail "row A: a mailbox was named as not answering with all three up"; fi
fund_lease "$lease_a" "$agent_account" A
# The order is accepted; the row passes only when the signed image really runs (RUNNING means a container id is set).
if [[ -n "$workload_a" ]]; then
  if ! wait_until 300 5 "row A: the signed workload to be RUNNING" container_runs "$workload_a"; then
    echo "row A: the Agent's delivery, refusal and deploy lines:" >&2
    grep -iE "pull watcher|delivery|refus|deploy|signature|signer|lease|ERROR|WARN" "$agent_dir/start.log" | tail -n 60 >&2 || true
    fail "row A: the signed workload did not reach RUNNING"
  fi
else
  fail "row A: could not read the workload id from the submit output"
fi
log "1. row A: the signed policy lease $lease_a was accepted with all three mailboxes up, and its container is RUNNING"

# Row B: stop one mailbox; the policy is still accepted on two of three, and the stopped one is named.
kill "$mailbox_pid_a" >/dev/null 2>&1 || true
wait "$mailbox_pid_a" 2>/dev/null || true
stopped_url="http://127.0.0.1:${mailbox_ports[0]}"
delivery_csv="http://127.0.0.1:${mailbox_ports[1]},http://127.0.0.1:${mailbox_ports[2]}"
lease_b="$(submit_policy B "$tenant_key_id" "$agent_account" "$mailbox_csv")" \
  || fail "row B: the policy was refused with one mailbox stopped, but two of three answer ($test_dir/submit-B.out)"
grep -q "$stopped_url" "$test_dir/submit-B.out" || fail "row B: the stopped mailbox $stopped_url was not named"
fund_lease "$lease_b" "$agent_account" B
log "2. row B: with one mailbox stopped the policy was still accepted ($lease_b), and $stopped_url was named"

# Row C: the policy names a signer that is not the tenant's key. Refused before payment.
if lease_c="$(submit_policy C "$wrong_key_id" "$agent_account" "$mailbox_csv")"; then
  fail "row C: a policy naming another signer was accepted (lease $lease_c)"
fi
grep -q "not one of the signers the policy names" "$test_dir/submit-C.out" \
  || fail "row C: refused, but not for the signer reason (see $test_dir/submit-C.out)"
log "3. row C: a policy that names another signer was refused before payment"

# Row D: the provider is not registered on this chain. Refused before payment.
unknown_account="$(printf '%064x' 1)"
if lease_d="$(submit_policy D "$tenant_key_id" "$unknown_account" "$mailbox_csv")"; then
  fail "row D: a policy for an unregistered provider was accepted (lease $lease_d)"
fi
grep -q "the provider is not registered on this chain" "$test_dir/submit-D.out" \
  || fail "row D: refused, but not for the unregistered-provider reason (see $test_dir/submit-D.out)"
log "4. row D: a policy for an unregistered provider was refused before payment"

# Row F, the control: the suite-only tool with a correctly signed image really runs.
submit_tool="$nocheck"
lease_f="$(submit_policy F "$tenant_key_id" "$agent_account" "$mailbox_csv")" \
  || fail "row F: the control order (correctly signed) was refused ($test_dir/submit-F.out)"
workload_f="$(sed -n 's/^workload_id: *//p' "$test_dir/submit-F.out" | head -1 | tr -d '[:space:]')"
fund_lease "$lease_f" "$agent_account" F
wait_until 300 5 "row F: the control workload to be RUNNING" \
  container_runs "$workload_f" \
  || fail "row F: the control workload did not reach RUNNING (see $agent_dir/start.log)"
log "6. row F: the control with a correctly signed image, sent past the tool's check, runs (RUNNING)"

# Row G: the same suite-only tool sends an order whose policy names another signer than the one that signed.
# The Agent must refuse it by name, start no container and charge nothing (the escrow is not funded).
lease_g="$(submit_policy G "$wrong_key_id" "$agent_account" "$mailbox_csv")" \
  || fail "row G: the suite-only tool did not send the order past its check ($test_dir/submit-G.out)"
workload_g="$(sed -n 's/^workload_id: *//p' "$test_dir/submit-G.out" | head -1 | tr -d '[:space:]')"
wait_until 240 5 "row G: the Agent's named refusal" \
  grep -q "no signature is by a signer the spec names" "$agent_dir/start.log" \
  || fail "row G: the Agent did not refuse the order by name (see $agent_dir/start.log)"
[[ -n "$workload_g" ]] || fail "row G: could not read the workload id from the submit output"
containers_g="$(docker ps -a --filter "label=openinfra.workload_id=$workload_g" --format '{{.ID}} {{.Status}}')" || fail "row G: docker ps failed"
[[ -z "$containers_g" ]] || fail "row G: a container was made for the refused order: $containers_g"
submit_tool=""
log "7. row G: the Agent refused an order that named another signer, by name; no container started; nothing was funded"

# Row E: the provider turns enforcement off and restarts. Its last statement is taken back, so a new order
# with the policy is refused before payment, because the newest statement says "no".
old_pid="$(cat "$agent_dir/agent.pid")"
kill "$old_pid" || fail "row E: could not stop the Agent"
wait_until 60 1 "row E: the Agent to exit" bash -c "! kill -0 $old_pid 2>/dev/null || grep -q '^State:.Z' /proc/$old_pid/status"
unset OPENINFRA_AGENT_IMAGE_SIGNATURE_ENFORCE
launch_agent "$agent_dir" "$agent_dir/agent.pid" || fail "row E: the Agent did not restart with enforcement off"
wait_until 120 2 "row E: the restarted Agent to be ready" \
  grep -qE "encryption key published on chain|already carries this Agent's encryption key" "$agent_dir/start.log" \
  || fail "row E: the restarted Agent never reached its ready state (see $agent_dir/start.log)"
# The helper truncates start.log on each start, so the restarted log holds only this run's lines.
wait_until 240 5 "row E: the withdrawal to be published" \
  grep -q "the last statement is taken back" "$agent_dir/start.log" \
  || fail "row E: the Agent did not take its statement back after the restart"
sleep 30
if lease_e="$(submit_policy E "$tenant_key_id" "$agent_account" "$mailbox_csv")"; then
  fail "row E: an order with the policy was accepted after enforcement was switched off (lease $lease_e)"
fi
grep -q 'the newest valid statement says the provider does not enforce' "$test_dir/submit-E.out" \
  || fail "row E: refused, but not for the enforcement reason (see $test_dir/submit-E.out)"
log "5. row E: after the switch went off and the Agent restarted, the order with the policy was refused before payment"

log "suite 116-image-signer-policy passed: rows A (RUNNING), B, C, D, F (control, RUNNING), G (live Agent refusal), E (enforcement off, restart); the stop refund is proven in its own suite and not repeated here"
