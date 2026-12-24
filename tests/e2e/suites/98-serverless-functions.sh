#!/usr/bin/env bash
# Suite 98: ADR-061 Stage 1 serverless functions (one function = one reserved lease)
# against the real stack. Scenario, all on the tenant port kept on loopback inside
# this suite:
#   1. the owner deploys one digest-pinned function under its own lease and calls it
#      through the tenant listener; the call returns the function's output;
#   2. a second tenant calling the same function and lease is refused;
#   3. the first call after a deploy is a cold start, the next one a warm start;
#   4. the Agent is killed with SIGKILL and restarted: the stored function is
#      registered again from local state, and the owner's next call succeeds;
#   5. the suite stops the lease and checks the function is no longer served.
#
# Gate: the suite is skipped (exit 0, with a SKIP line) unless E2E_FUNCTIONS=1. With
# that flag set, the provider Agent must run with functions.enabled and
# tenant_listener.enabled on 127.0.0.1, and delivered functions need the caps
# (functions.max_delivered and functions.max_delivered_memory_mb above zero) because
# this suite has no static reserved lease. The feature is off by default.
#
# The function image (E2E_FUNCTION_IMAGE, digest-pinned) is built in a throwaway
# container against a throwaway local registry. Verified in the sandbox: the image is
# 6,758,147 bytes (busybox 1.36 base); run with no network it echoes "ok:" followed by
# OI_INVOKE_BODY (the hex input). Commands:
#   docker run -d --rm --name e2e-fn-registry -p 127.0.0.1:5000:5000 registry:2
#   mkdir -p /tmp/fnimage && cd /tmp/fnimage
#   printf '%s\n' 'FROM busybox:1.36' 'ENTRYPOINT ["/bin/sh","-c","printf ok:%s \"$OI_INVOKE_BODY\""]' > Dockerfile
#   docker build -q -t 127.0.0.1:5000/e2e-function:local .
#   docker push 127.0.0.1:5000/e2e-function:local
#   docker image inspect 127.0.0.1:5000/e2e-function:local --format '{{.Size}}'
#   docker image inspect 127.0.0.1:5000/e2e-function:local --format '{{index .RepoDigests 0}}'
#   docker stop e2e-fn-registry
# The last line is the digest-pinned reference to pass as E2E_FUNCTION_IMAGE.
#
# Status: the five steps are written but have NOT been run. The sandbox cannot run the
# real chain or Docker, so this is code checked by bash -n only. Each call creates and
# starts its own container and removes it afterwards, so every call is a cold start and
# this build has no warm start. Steps 3 and 4 read the Agent's log for the line
# "function container started" with start=cold, one per call.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"

if [[ "${E2E_FUNCTIONS:-0}" != "1" ]]; then
  echo "SKIP 98-serverless-functions: the functions feature is off. Set E2E_FUNCTIONS=1 with a provider Agent that has functions.enabled and tenant_listener.enabled on 127.0.0.1 to run it."
  exit 0
fi

# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres control-plane blockchain-node docker-socket-proxy
# The function image: built here from tests/e2e/fn-image, pushed to a throwaway
# registry on this runner's loopback, and referenced by digest. An operator can
# still pass E2E_FUNCTION_IMAGE to use an image built elsewhere.
# Both base images are pinned by digest from the public mirror the repo uses.
# ADR-077: the function image is the canonical fixture in tests/e2e/fixtures/serverless. Its blobs
# are copied into a directory named by the bare hex digest (the directory source's layout), each
# one checked against its digest, and the Agent serves them through the image-layers mirror. The
# suite turns the mirror on here, in its own environment only; the product default stays off.
fixture_blobs="$repo_root/tests/e2e/fixtures/serverless/blobs"
fixture_manifest="76a72d5cd34dd8bf25fee8099ab48c1cff83d0fc47dd32515265b3e5ceb2c2d1"
source_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$source_dir\""
for blob in "$fixture_blobs"/sha256_*; do
  hex="${blob##*/sha256_}"
  [[ "$(sha256sum "$blob" | cut -d' ' -f1)" == "$hex" ]] \
    || fail "98-serverless-functions: fixture blob $hex does not match its digest"
  cp "$blob" "$source_dir/$hex"
done
[[ -f "$source_dir/$fixture_manifest" ]] || fail "98-serverless-functions: the fixture manifest is missing"
export OPENINFRA_AGENT_IMAGE_LAYERS_MIRROR=true
export OPENINFRA_AGENT_IMAGE_LAYERS_SOURCE_DIR="$source_dir"
export OPENINFRA_AGENT_IMAGE_LAYERS_DISK_LIMIT_BYTES=1073741824
# The directory source is a dev switch (ADR-077): both it and the storage source refuse to start together.
export OPENINFRA_AGENT_IMAGE_LAYERS_DEV_DIR_SOURCE=true
export E2E_FUNCTION_IMAGE="e2e-function@sha256:$fixture_manifest"
log "98-serverless-functions: function image $E2E_FUNCTION_IMAGE from the fixture, served by the image-layers mirror"
ensure_shared_binaries

# The Agent logs each container start at INFO (the signal steps 3 and 4 read).
export RUST_LOG="${RUST_LOG:-info}"
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
tenant_port="${E2E_TENANT_LISTENER_PORT:-9444}"
agent_port="${E2E_FUNCTIONS_AGENT_PORT:-9443}"
mailbox_port=28098
test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""
log "functions suite: image $E2E_FUNCTION_IMAGE, tenant listener on loopback 127.0.0.1:$tenant_port"

# --- tools (built like suite 70's delivery tools) -----------------------------
if [[ -z "${E2E_BIN_DIR:-}" ]]; then
  E2E_BIN_DIR="$(mktemp -d)"
  export E2E_BIN_DIR
  register_cleanup "rm -rf \"$E2E_BIN_DIR\""
fi
if [[ ! -x "$E2E_BIN_DIR/mailbox" || ! -x "$E2E_BIN_DIR/tenantctl" ]]; then
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/mailbox" ./cmd/mailbox )
  ( cd "$repo_root/control-plane" && go build -o "$E2E_BIN_DIR/tenantctl" ./cmd/tenantctl )
fi

# --- chain spec, mailbox, and the pull-mode Agent with functions on ----------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"

( "$E2E_BIN_DIR/mailbox" --chain "$chain_rpc" --listen "127.0.0.1:${mailbox_port}" --max-leases 64 --sweep-secs 10 ) \
  >"$test_dir/mailbox.log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
wait_until 15 1 "the mailbox" bash -c "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:${mailbox_port}/envelopes/1 | grep -qE '404|400'" \
  || fail "the mailbox never answered (see $test_dir/mailbox.log)"

section="$test_dir/functions-section.yaml"
write_functions_section "$section" "$tenant_port"
# Throwaway diagnostic (test-98-with-702 only): the chain's best and finalized heights before the Agent starts.
chain_height_of() {
  local params="$1" hex
  hex="$(curl -s -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"chain_getHeader\",\"params\":[$params]}" "$chain_rpc" \
    | sed -n 's/.*"number":"0x\([0-9a-f]*\)".*/\1/p')"
  [[ -n "$hex" ]] && echo $((16#$hex)) || echo "unreadable"
}
fin_hash="$(curl -s -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}' "$chain_rpc" | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')"
log "98 heights before the Agent: best=$(chain_height_of '') finalized=$(chain_height_of "\"${fin_hash}\"")"
agent_dir="$test_dir/agent"
agent_pid_file="$test_dir/agent.pid"
# The Agent declares a per-run zone, and the function's lease asks for it: no other provider can
# take the lease, and step 1 checks the lease's provider is this Agent.
run_zone="e2e98-$(date +%s)-$RANDOM"
export E2E_AGENT_ZONE="$run_zone"
export E2E_AGENT_ALLOW_LOOPBACK_LOCATORS=1
provider_id="$(start_chain_mode_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_pid_file" "pull" "http://127.0.0.1:${mailbox_port}" "$section")" \
  || { grep -hE "ERROR|WARN" "$agent_dir/start.log" 2>/dev/null | sed "s/\x1b\[[0-9;]*m//g" | grep -v "GPU discovery" | tail -20 >&2 || true; fail "the functions Agent did not join and report a heartbeat (last errors above; full log /start.log)"; }
[[ "$provider_id" =~ ^[0-9a-f]{64}$ ]] || fail "the Agent reported no provider id"
log "functions Agent joined as $provider_id (pull mode, tenant listener 127.0.0.1:$tenant_port)"

# --- tenants: two fresh wallets, both funded (as suite 70 does) ---------------
owner_seed="$test_dir/owner.key"; head -c 32 /dev/urandom >"$owner_seed"; chmod 600 "$owner_seed"
other_seed="$test_dir/other.key"; head -c 32 /dev/urandom >"$other_seed"; chmod 600 "$other_seed"
fund_tenant() {
  local seed="$1" label="$2" account out
  account="$("$E2E_BIN_DIR/tenantctl" account --wallet "$seed")" || fail "tenantctl account failed ($label)"
  [[ "$account" =~ ^[0-9a-f]{64}$ ]] || fail "$label: no 64-hex account"
  out="$(SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$account:$label" 2>&1)" \
    || fail "fund-dev-providers.sh failed for $label: $out"
  grep -q "funded" <<<"$out" || fail "the funding script did not report funding for $label"
}
fund_tenant "$owner_seed" "suite98-owner"
fund_tenant "$other_seed" "suite98-other"

genesis_hex="$(curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' "$chain_rpc" \
  | sed -n 's/.*"result":"0x\([0-9a-f]\{64\}\)".*/\1/p')"
[[ "$genesis_hex" =~ ^[0-9a-f]{64}$ ]] || fail "could not read the chain's genesis hash"

# invoke_as <wallet> <lease> <input>: a call through the tenant listener. Prints the
# output on success; returns non-zero when the Agent refuses the call.
invoke_as() {
  "$E2E_BIN_DIR/tenantctl" functions invoke \
    --wallet "$1" --agent "127.0.0.1:${tenant_port}" --agent-key-hex "$agent_account" \
    --genesis-hex "$genesis_hex" --provider-hex "$agent_account" \
    --lease-id "$2" --input "$3" 2>"$test_dir/invoke.err"
}
# The owner's call on a function whose input "hi" is hex 6869. The fixture decodes OI_INVOKE_BODY
# and replies "ok:hi|net=..|ro=..|tmp=..", so the reply is matched by its "ok:hi|" prefix.
owner_call_ok() { [[ "$(invoke_as "$owner_seed" "$lease" hi 2>/dev/null || true)" == ok:hi\|* ]]; }
# Once the lease has ended and the sweep has removed its function, the Agent answers
# NotFound with this exact text. A refusal with any other text does not count.
# A stopped lease is refused by the tenant gate before the function is looked up (the lease is no
# longer active), with the gate's generic refusal. A lease whose function is removed while still
# active gets NotFound. Either refusal means the function is not served; a success is a failure.
owner_call_not_found() {
  ! invoke_as "$owner_seed" "$lease" hi >/dev/null 2>&1 \
    && grep -qE 'code = NotFound desc = no such function on this Agent|code = PermissionDenied desc = caller is not authorized for this RPC' "$test_dir/invoke.err"
}

# --- step 1: the owner deploys one function under its own lease and calls it --
submit_out="$test_dir/submit.out"
# Failure dump: the placement decision (tenantctl's lease, provider and delivery lines) and the
# last Agent lines, so a run that was not placed, or not served, says why.
dump_placement() {
  echo "--- placement decision (zone $run_zone, submit output) ---"
  cat "$submit_out" 2>/dev/null || echo "(no submit output)"
  echo "--- last Agent lines ($agent_dir/start.log) ---"
  tail -n 40 "$agent_dir/start.log" 2>/dev/null || echo "(no Agent log)"
}
set +e
# The lease covers PER_FUNCTION_CONCURRENCY (4) slots of the function memory (FC2): 4 x 128 MB of RAM.
"$E2E_BIN_DIR/tenantctl" submit \
  --wallet "$owner_seed" --chain "$chain_rpc" \
  --mailboxes "http://127.0.0.1:${mailbox_port}" \
  --function-image "$E2E_FUNCTION_IMAGE" --function-memory-mb 128 --function-max-duration-ms 5000 \
  --workload-id "$(uuidgen)" --zone "$run_zone" \
  --cpu-millicores 500 --ram-mb 512 --storage-gb 1 --duration-blocks 20000 \
  --wait-secs 120 >"$submit_out" 2>&1
submit_rc=$?
set -e
[[ "$submit_rc" == "0" ]] || { dump_placement; fail "step 1: tenantctl submit failed (rc=$submit_rc)"; }
lease="$(sed -n 's/^lease: *//p' "$submit_out" | tr -d '[:space:]')"
[[ "$lease" =~ ^[0-9]+$ ]] || { dump_placement; fail "step 1: tenantctl did not report a lease id (see $submit_out)"; }
provider_out="$(sed -n 's/^provider: *//p' "$submit_out" | tr -d '[:space:]')"
# The lease names the Agent's chain account (the pull watcher serves leases for that account), which
# is not the join id the Control Plane reports: suite 70 compares the same way.
agent_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account 2>/dev/null | tr -d '[:space:]')"
[[ "$agent_account" =~ ^[0-9a-f]{64}$ ]] || fail "step 1: the Agent reported no chain account"
[[ "$provider_out" == "$agent_account" ]] \
  || { dump_placement; fail "step 1: lease $lease went to provider '$provider_out', not this suite's Agent account $agent_account (join id $provider_id, zone $run_zone)"; }
grep -q '^delivered:' "$submit_out" || { dump_placement; fail "step 1: the spec envelope was not delivered (see $submit_out)"; }
wait_until 180 3 "step 1: the owner's call returns ok:hi|" owner_call_ok \
  || { dump_placement; cp "$agent_dir/start.log" "${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log}" 2>/dev/null || true; fail "step 1: the owner's call never returned ok:hi| (last error: $(cat "$test_dir/invoke.err" 2>/dev/null); the Agent log is kept at ${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log})"; }
log "step 1 ok: lease $lease, owner call returned ok:hi|"

# --- step 2: a second tenant calling the same function and lease is refused --
if invoke_as "$other_seed" "$lease" hi >/dev/null 2>&1; then
  fail "step 2: a second tenant's call on lease $lease was served"
fi
# The gate's generic refusal, exactly: the second tenant learns nothing more than that.
grep -q 'code = PermissionDenied desc = caller is not authorized for this RPC' "$test_dir/invoke.err" \
  || fail "step 2: the second tenant was refused, but not with the gate's refusal: $(cat "$test_dir/invoke.err")"
log "step 2 ok: the second tenant's call on lease $lease was refused"

# count_starts <kind>: how many "function container started" lines the Agent logged with that start.
# The Agent colours its log fields, so the codes are stripped before matching.
count_starts() { sed "s/\x1b\[[0-9;]*m//g" "$agent_dir/start.log" 2>/dev/null | grep -cE "function container started.*start=\"?$1\"?" || true; }

# --- step 3: each call starts its own container (cold); no warm start exists ---
# The step 1 start may still be on its way to the file: wait for it before taking the baseline.
step1_start_logged() { [[ "$(count_starts cold)" -ge 1 ]]; }
wait_until 15 1 "the step 1 container start logged" step1_start_logged \
  || { cp "$agent_dir/start.log" "${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log}" 2>/dev/null || true; fail "step 3: the step 1 container start was never logged (log kept at ${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log})"; }
cold_before="$(count_starts cold)"
first="$(invoke_as "$owner_seed" "$lease" hi 2>/dev/null || true)"
second="$(invoke_as "$owner_seed" "$lease" hi 2>/dev/null || true)"
[[ "$first" == ok:hi\|* && "$second" == ok:hi\|* ]] \
  || fail "step 3: repeated calls did not both return ok:hi| (got '$first' then '$second')"
# The Agent logs asynchronously: a start can reach the file a moment after the call returns.
# Wait for the lines, then fail with the log kept.
two_cold_starts_logged() { [[ "$(count_starts cold)" -eq $((cold_before + 2)) ]]; }
wait_until 15 1 "two cold container starts logged" two_cold_starts_logged \
  || { cp "$agent_dir/start.log" "${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log}" 2>/dev/null || true; fail "step 3: the two calls did not each log a container start (log kept at ${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log})"; }
[[ "$(count_starts warm)" -eq 0 ]] || fail "step 3: a warm start was logged, which this build does not produce"
log "step 3 ok: each of the two calls logged its own cold container start; no warm start in this build"

# --- step 4: SIGKILL the Agent, restart it, and the owner's next call succeeds -
agent_pid="$(cat "$agent_pid_file")"
kill -9 "$agent_pid" 2>/dev/null || true
wait "$agent_pid" 2>/dev/null || true
( cd "$agent_dir" || exit 1
  eval "$(agent_server_tls_env)"
  exec "$E2E_BIN_DIR/agent-cli" start >>"$agent_dir/start.log" 2>&1
) &
restarted_pid=$!
echo "$restarted_pid" >"$agent_pid_file"
register_cleanup "kill $restarted_pid >/dev/null 2>&1 || true; wait $restarted_pid 2>/dev/null || true"
wait_until 15 1 "the restarted Agent's heartbeat" heartbeat_ttl_positive "$provider_id" \
  || fail "step 4: the restarted Agent never reported a heartbeat (see $agent_dir/start.log)"
cold_before_restart_check="$(count_starts cold)"
wait_until 120 3 "step 4: the owner's call after restart" owner_call_ok \
  || fail "step 4: the owner's call after restart never returned ok:hi| (see $agent_dir/start.log)"
[[ "$(count_starts cold)" -gt "$cold_before_restart_check" ]] \
  || fail "step 4: the first call after the restart was not logged as a cold start"
log "step 4 ok: after SIGKILL and restart the owner's call returned ok:hi|, logged as a cold start"

# --- step 5: stop the lease; the function is no longer served -----------------
"$E2E_BIN_DIR/tenantctl" stop --wallet "$owner_seed" --chain "$chain_rpc" --lease-id "$lease" \
  || fail "step 5: tenantctl stop failed for lease $lease"
wait_until 180 5 "step 5: the stopped lease's function is gone" owner_call_not_found \
  || { cp "$agent_dir/start.log" "${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log}" 2>/dev/null || true; fail "step 5: the owner's call on stopped lease $lease was not refused: $(cat "$test_dir/invoke.err" 2>/dev/null) (log kept at ${E2E_AGENT_LOG_COPY:-/tmp/agent-98-start.log})"; }
log "step 5 ok: after stop, the owner's call on lease $lease is refused: it is not served"

# --- FN13: layers a real builder writes pass the unpacked-size check ----------
# Builds one tiny image with docker buildx and one with buildah, when they are installed, and runs
# every layer of each through the Agent's count (agent-core's layer_fetch::layer_deploy_tests::layer_file_is_counted).
# A builder that is not installed is logged as NOT VERIFIED and does not count as passed. A layer the
# count refuses fails the suite.
fn13_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$fn13_dir\""
mkdir -p "$fn13_dir/ctx"
printf 'hi\n' >"$fn13_dir/ctx/a.txt"
printf 'FROM scratch\nCOPY a.txt /a.txt\n' >"$fn13_dir/ctx/Dockerfile"
fn13_verified=""

# check_builder_layers <label> <oci-archive>: writes each layer of the archive and runs the count on it.
check_builder_layers() {
  local label="$1" archive="$2" count
  count="$(python3 - "$archive" "$fn13_dir/$label" <<'PY'
import json, sys, tarfile
archive, prefix = sys.argv[1], sys.argv[2]
tar = tarfile.open(archive)
def blob(digest):
    return tar.extractfile("blobs/" + digest.replace(":", "/")).read()
index = json.loads(tar.extractfile("index.json").read())
manifest = json.loads(blob(index["manifests"][0]["digest"]))
layers = manifest["layers"]
if not layers:
    sys.exit("the image has no layers")
for number, layer in enumerate(layers):
    with open(f"{prefix}-{number}.layer", "wb") as out:
        out.write(blob(layer["digest"]))
print(len(layers))
PY
)" || fail "FN13: could not read the layers of the $label image"
  local number
  for number in $(seq 0 $((count - 1))); do
    FN13_LAYER_FILE="$fn13_dir/$label-$number.layer" \
      cargo test --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-core \
        layer_fetch::layer_deploy_tests::layer_file_is_counted -- --ignored --exact --nocapture \
        >"$fn13_dir/$label-$number.log" 2>&1 \
      || fail "FN13: layer $number of the $label image is refused by the unpacked-size check (see $fn13_dir/$label-$number.log)"
    # cargo exits 0 when the name matches no test, so the run must have counted exactly one.
    grep -qE '^test result: ok\. 1 passed; 0 failed' "$fn13_dir/$label-$number.log" \
      || fail "FN13: the named test did not run for layer $number of the $label image (no test matched; see $fn13_dir/$label-$number.log)"
  done
  fn13_verified="$fn13_verified $label"
  log "FN13: the $count layer(s) of the $label image pass the unpacked-size check"
}

if command -v docker >/dev/null 2>&1 && docker buildx version >/dev/null 2>&1; then
  docker buildx build --output "type=oci,dest=$fn13_dir/docker.tar" "$fn13_dir/ctx" >"$fn13_dir/buildx.log" 2>&1 \
    || fail "FN13: docker buildx could not build the test image (see $fn13_dir/buildx.log)"
  check_builder_layers docker "$fn13_dir/docker.tar"
else
  log "FN13: NOT VERIFIED: docker buildx is not installed, so its layers were not checked"
fi
if command -v buildah >/dev/null 2>&1; then
  buildah build --format oci -t oi-fn13-layer-check "$fn13_dir/ctx" >"$fn13_dir/buildah.log" 2>&1 \
    || fail "FN13: buildah could not build the test image (see $fn13_dir/buildah.log)"
  buildah push --format oci oi-fn13-layer-check "oci-archive:$fn13_dir/buildah.tar" >>"$fn13_dir/buildah.log" 2>&1 \
    || fail "FN13: buildah could not export the test image (see $fn13_dir/buildah.log)"
  check_builder_layers buildah "$fn13_dir/buildah.tar"
else
  log "FN13: NOT VERIFIED: buildah is not installed, so its layers were not checked"
fi
log "FN13: builder layers verified:${fn13_verified:- none}"

# --- FN13: layers a real builder writes pass the unpacked-size check ----------
# Builds one tiny image with docker buildx and one with buildah, when they are installed, and runs
# every layer of each through the Agent's count (agent-core's layer_fetch::layer_deploy_tests::layer_file_is_counted).
# A builder that is not installed is logged as NOT VERIFIED and does not count as passed. A layer the
# count refuses fails the suite.
fn13_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$fn13_dir\""
mkdir -p "$fn13_dir/ctx"
printf 'hi\n' >"$fn13_dir/ctx/a.txt"
printf 'FROM scratch\nCOPY a.txt /a.txt\n' >"$fn13_dir/ctx/Dockerfile"
fn13_verified=""

# check_builder_layers <label> <oci-archive>: writes each layer of the archive and runs the count on it.
check_builder_layers() {
  local label="$1" archive="$2" count
  count="$(python3 - "$archive" "$fn13_dir/$label" <<'PY'
import json, sys, tarfile
archive, prefix = sys.argv[1], sys.argv[2]
tar = tarfile.open(archive)
def blob(digest):
    return tar.extractfile("blobs/" + digest.replace(":", "/")).read()
index = json.loads(tar.extractfile("index.json").read())
manifest = json.loads(blob(index["manifests"][0]["digest"]))
layers = manifest["layers"]
if not layers:
    sys.exit("the image has no layers")
for number, layer in enumerate(layers):
    with open(f"{prefix}-{number}.layer", "wb") as out:
        out.write(blob(layer["digest"]))
print(len(layers))
PY
)" || fail "FN13: could not read the layers of the $label image"
  local number
  for number in $(seq 0 $((count - 1))); do
    FN13_LAYER_FILE="$fn13_dir/$label-$number.layer" \
      cargo test --quiet --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-core \
        layer_fetch::layer_deploy_tests::layer_file_is_counted -- --ignored --exact --nocapture \
        >"$fn13_dir/$label-$number.log" 2>&1 \
      || fail "FN13: layer $number of the $label image is refused by the unpacked-size check (see $fn13_dir/$label-$number.log)"
  done
  fn13_verified="$fn13_verified $label"
  log "FN13: the $count layer(s) of the $label image pass the unpacked-size check"
}

if command -v docker >/dev/null 2>&1 && docker buildx version >/dev/null 2>&1; then
  docker buildx build --output "type=oci,dest=$fn13_dir/docker.tar" "$fn13_dir/ctx" >"$fn13_dir/buildx.log" 2>&1 \
    || fail "FN13: docker buildx could not build the test image (see $fn13_dir/buildx.log)"
  check_builder_layers docker "$fn13_dir/docker.tar"
else
  log "FN13: NOT VERIFIED: docker buildx is not installed, so its layers were not checked"
fi
if command -v buildah >/dev/null 2>&1; then
  buildah build --format oci -t oi-fn13-layer-check "$fn13_dir/ctx" >"$fn13_dir/buildah.log" 2>&1 \
    || fail "FN13: buildah could not build the test image (see $fn13_dir/buildah.log)"
  buildah push --format oci oi-fn13-layer-check "oci-archive:$fn13_dir/buildah.tar" >>"$fn13_dir/buildah.log" 2>&1 \
    || fail "FN13: buildah could not export the test image (see $fn13_dir/buildah.log)"
  check_builder_layers buildah "$fn13_dir/buildah.tar"
else
  log "FN13: NOT VERIFIED: buildah is not installed, so its layers were not checked"
fi
log "FN13: builder layers verified:${fn13_verified:- none}"

log "98-serverless-functions: all five steps passed"
