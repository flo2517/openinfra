#!/usr/bin/env bash
# Suite 82: the ADR-069 gateway, first request. Scope of this file as written:
#   check 1 (off by default): the gateway binary without --enable listens on nothing, exits 0 and
#   says it is off; --enable without its required flags is refused before any listener starts.
#   checks 2 to 6, 8 and 9 run on the full stack: the Agent signs the record of a lease and the
#   mailbox stores it (2); a registered gateway reads it with a signed GET (3); unregistered and
#   wrong-key gateways get 404 after a good read (4, 5); a block outside the window is refused (6);
#   a stopped workload's record stops being served (8); the refusals look the same (9).
#   Check 7 of this file (a lease whose consumer is the wallet, with a running gateway intake) is
#   not written here. Suite 102 covers it: its steps 2, 4 and 6 to 8 use a wallet-consumer lease
#   and the gateway intake, and its requests go through the gateway.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

bin_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$bin_dir\""
(cd "$repo_root/control-plane" && go build -o "$bin_dir/gateway" ./cmd/gateway)

# Check 1a: off by default. No --enable: exit 0, a message, nothing listening.
out="$("$bin_dir/gateway" 2>&1)" || fail "the gateway without --enable exited non-zero"
grep -q "off" <<<"$out" || fail "the gateway without --enable did not say it is off"

# Check 1b: --enable without its required flags is refused before any listener starts.
if err="$("$bin_dir/gateway" --enable 2>&1)"; then
  fail "--enable without --chain and the other required flags was accepted"
fi
grep -q "needs --chain" <<<"$err" || fail "the refusal did not name the missing flags"

log "suite 82: check 1 (off by default) passed"

# --- checks 2 to 9 run on the stack: they need the chain, the Control Plane and an Agent ---
# Check 2 (publish, the short path): a workload gives an Agent a lease; the Agent signs
# the lease's record for its present key, and the mailbox stores it (ADR-069 Amendment 3).
require_stack_up blockchain-node
ensure_shared_binaries

stack_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$stack_dir\""
mailbox_tls_port=28181
agent_port=28182
chain_rpc="${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}"
(cd "$repo_root/control-plane" && go build -o "$stack_dir/mailbox" ./cmd/mailbox) || fail "the mailbox does not build"
(cd "$repo_root/control-plane" && go build -o "$stack_dir/gwtool" ./cmd/gwtool) || fail "the gateway test tool does not build"

# The mailbox's certificate: a loopback CA, and a server certificate with the address as SAN.
mkdir -p "$stack_dir/mb"
openssl req -x509 -newkey ed25519 -nodes -keyout "$stack_dir/mb/ca.key" -out "$stack_dir/mb/ca.crt" -days 2 \
  -subj "/CN=suite 82 mailbox CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null \
  && openssl req -newkey ed25519 -nodes -keyout "$stack_dir/mb/tls.key" -out "$stack_dir/mb/tls.csr" -subj "/CN=mailbox" 2>/dev/null \
  && openssl x509 -req -in "$stack_dir/mb/tls.csr" -CA "$stack_dir/mb/ca.crt" -CAkey "$stack_dir/mb/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') -out "$stack_dir/mb/tls.crt" 2>/dev/null \
  || fail "could not make the mailbox certificates"

# The chain spec the Agent reads: the dev chain, with the one mailbox of the published list.
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$stack_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/30333/p2p/$peer_id" || fail "chain spec export failed"
jq --arg url "https://127.0.0.1:${mailbox_tls_port}" --rawfile ca "$stack_dir/mb/ca.crt" \
   '.properties.endpointMailboxes = [{url: $url, ca: $ca, operator: "suite 82 operator"}]' "$chain_spec_path" >"$chain_spec_path.new" \
  && mv "$chain_spec_path.new" "$chain_spec_path" || fail "could not publish the mailbox list in the chain spec"

# The mailbox, with lease records on (the route is off without the flag).
mailbox_log="$stack_dir/mailbox.log"
"$stack_dir/mailbox" --chain "$chain_rpc" --listen 127.0.0.1:28180 \
  --tls-listen "127.0.0.1:${mailbox_tls_port}" --tls-cert "$stack_dir/mb/tls.crt" --tls-key "$stack_dir/mb/tls.key" \
  --lease-records --lease-mailbox-id "https://127.0.0.1:${mailbox_tls_port}" >"$mailbox_log" 2>&1 &
mailbox_pid=$!
register_cleanup "kill $mailbox_pid >/dev/null 2>&1 || true; wait $mailbox_pid 2>/dev/null || true"
wait_until 60 1 "the mailbox's TLS port" bash -c "exec 3<>/dev/tcp/127.0.0.1/${mailbox_tls_port}" \
  || { tail -n 40 "$mailbox_log" >&2; fail "the mailbox did not start"; }

# The zone the workload is placed in: only this suite's Agent is in it.
zone="e2e-82-$(unique_suffix)"

# The Agent: a verify-mode daemon in the zone, lease records on in its config and on its
# command line. Its advertised address is the loopback one the record carries (a literal IP).
agent_dir="$(mktemp -d)"
agent_log="$agent_dir/start.log"
E2E_AGENT_ZONE="$zone" \
E2E_AGENT_START_FLAGS="--lease-records" \
E2E_AGENT_CONFIG_EDIT="sed -i -e 's#^  advertised_endpoint: .*#  advertised_endpoint: https://127.0.0.1:${agent_port}#' -e 's/^  lease_records: .*/  lease_records: true/' config.yaml && grep -q '^  lease_records: true$' config.yaml && grep -q '^  advertised_endpoint: https://127.0.0.1:${agent_port}$' config.yaml" \
  start_chain_verify_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid" >/dev/null \
  || { tail -n 60 "$agent_log" >&2 || true; fail "the verify Agent did not start with lease records on"; }

# A tenant and a workload in that zone (suite 60's pattern).
create_user_output="$("$E2E_BIN_DIR/controlplane-admin" create-user "e2e-gateway-82")"
api_key="$(sed -n 's/^api_key: //p' <<<"$create_user_output" | awk '{print $1}')"
[[ "$api_key" =~ ^oiu_[0-9a-f]{64}$ ]] || fail "create-user did not return an api_key"
docker pull -q registry.k8s.io/pause:3.9 >/dev/null || fail "the pause image does not pull"
deploy_image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' registry.k8s.io/pause:3.9)"
cd "$repo_root"
submit_output="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" submit "$deploy_image_ref" 0.1 64 0 3600 --zone "$zone")" \
  || fail "the workload was not submitted: $submit_output"
workload_id="$(sed -n 's/^workload_id: //p' <<<"$submit_output")"
[[ "$workload_id" =~ ^[0-9a-f-]{36}$ ]] || fail "submit did not return a workload_id"

# The lease the workload was given, and its RUNNING state: the API's own state name, exactly. The
# loop stops early when the Agent rejects the deploy (AGENT_DEPLOY_FAILED), and says why.
lease_id=""
state=""
error_code=""
for _ in $(seq 60); do
  out="$(OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" get "$workload_id" 2>/dev/null || true)"
  lease_id="$(sed -n 's/^lease_id: //p' <<<"$out")"
  state="$(sed -n 's/^state: //p' <<<"$out")"
  error_code="$(sed -n 's/^error_code: //p' <<<"$out")"
  if [[ "$state" == "WORKLOAD_STATE_RUNNING" && "$lease_id" =~ ^[0-9]+$ ]]; then break; fi
  if [[ "$error_code" == "AGENT_DEPLOY_FAILED" ]]; then
    # The Control Plane's own log has the Agent's error text; the workload API does not.
    refusal="$(registry_refusal "$workload_id")"
    if [[ -n "$refusal" ]]; then
      fail "the registry refused the Agent's image pull (an anonymous pull rate limit, not a product fault): the workload $workload_id stays $state with AGENT_DEPLOY_FAILED on lease $lease_id; last Control Plane line: $refusal"
    fi
    fail "the Agent rejected the deployment of workload $workload_id (state $state, error_code AGENT_DEPLOY_FAILED, lease ${lease_id:-none}); the Control Plane log has the Agent's error"
  fi
  sleep 5
done
if [[ "$state" != "WORKLOAD_STATE_RUNNING" || ! "$lease_id" =~ ^[0-9]+$ ]]; then
  tail -n 60 "$agent_log" >&2
  fail "the workload did not reach RUNNING with a lease within 300 s (last state: ${state:-none}, lease: ${lease_id:-none}, error_code: ${error_code:-none})"
fi
log "workload $workload_id is RUNNING on lease $lease_id"

# Check 2: the Agent signs the lease's record and the mailbox stores it.
# The Agent's log is written with colour codes: strip them before matching.
logged() { sed 's/\x1b\[[0-9;]*m//g' "$2" | grep -q -- "$1"; }
wait_until 180 3 "the Agent signs the record of lease $lease_id" \
  logged "lease record: signed and sent.*lease=${lease_id}\b" "$agent_log" \
  || { grep -i "lease" "$agent_log" | tail -n 40 >&2; fail "check 2: the Agent did not sign a record for lease $lease_id"; }
wait_until 120 3 "the mailbox stores the record of lease $lease_id" \
  logged "lease endpoint record stored.*lease_id=${lease_id}\b" "$mailbox_log" \
  || { tail -n 40 "$mailbox_log" >&2; fail "check 2: the mailbox did not store the record of lease $lease_id"; }
log "check 2 (publish): the Agent signed the record of lease $lease_id for its present key, and the mailbox stored it"

# Check 3: a registered gateway reads the record through the mailbox with a signed GET, and
# the record verifies with the gateway's own code (gwtool, built from control-plane/cmd/gwtool).
# The gateway key and its transport key are made for this run only, never stored in the repo.
gw_dir="$stack_dir/gw"
mkdir -p "$gw_dir"
openssl genpkey -algorithm ed25519 -out "$gw_dir/gw-key.pem" 2>/dev/null \
  && openssl genpkey -algorithm ed25519 -out "$gw_dir/transport.pem" 2>/dev/null \
  && openssl pkey -in "$gw_dir/transport.pem" -pubout -outform DER | tail -c 32 > "$gw_dir/transport-public.bin" \
  || fail "check 3: could not make the gateway keys"
gw_account="$(openssl pkey -in "$gw_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
[[ "$gw_account" =~ ^[0-9a-f]{64}$ ]] || fail "check 3: the gateway account did not come out as 64 hex"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw_account:gateway" >/dev/null 2>&1 \
  || fail "check 3: could not fund the gateway account (the script verifies the landing itself)"
"$stack_dir/gwtool" register "$chain_rpc" "$gw_dir/gw-key.pem" "$gw_dir/transport-public.bin" "127.0.0.1:8443" \
  || fail "check 3: the gateway did not register on the chain"
provider_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)"
[[ "$provider_account" =~ ^[0-9a-f]{64}$ ]] || fail "check 3: agent-cli account did not print 64 hex"
wait_until 120 3 "the registered gateway reads and verifies lease $lease_id through the mailbox" \
  bash -c '"$0" read "$1" "$2" "$3" "$4" "$5" "$6" "$7" > "$8" 2>&1' \
  "$stack_dir/gwtool" "$chain_rpc" "https://127.0.0.1:${mailbox_tls_port}" "$stack_dir/mb/ca.crt" \
  "$gw_dir/transport.pem" "$gw_account" "$provider_account" "$lease_id" "$stack_dir/gwread.log" \
  || { tail -n 20 "$stack_dir/gwread.log" >&2; fail "check 3: the registered gateway's signed read of lease $lease_id did not verify"; }
log "check 3 (signed read): $(grep 'record verified' "$stack_dir/gwread.log") and $(grep 'changed copy refused' "$stack_dir/gwread.log")"

# Checks 4 to 6 and 8: each refusal is a probe that must answer exactly 404, and each one follows
# a successful probe of the same kind, so a mailbox that is down cannot pass as a refusal (GT1).
# Nothing here needs the last hop.
account_of() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n'; }
probe() {
  local transport="$1" account="$2" offset="${3:-}"
  local extra=()
  [[ -n "$offset" ]] && extra=("$offset")
  "$stack_dir/gwtool" probe "$chain_rpc" "https://127.0.0.1:${mailbox_tls_port}" "$stack_dir/mb/ca.crt" \
    "$transport" "$account" "$lease_id" "${extra[@]}" 2>&1
}
must_serve() {  # a good read of the same kind: the mailbox answers 200 with the record
  local out
  out="$(probe "$gw_dir/transport.pem" "$gw_account")"
  grep -q "^status: 200$" <<<"$out" || fail "$1: the mailbox did not serve lease $lease_id to the registered gateway: $out"
}
must_refuse() {  # a refusal: exactly 404, after a good read
  local label="$1"; shift
  local out
  out="$(probe "$@")"
  grep -q "^status: 404$" <<<"$out" || fail "$label: expected a 404 refusal, got: $out"
  printf '%s\n' "$out"
}

openssl genpkey -algorithm ed25519 -out "$gw_dir/unregistered.pem" 2>/dev/null \
  && openssl genpkey -algorithm ed25519 -out "$gw_dir/wrong-transport.pem" 2>/dev/null \
  || fail "check 4: could not make the test keys"
unregistered_account="$(account_of "$gw_dir/unregistered.pem")"

# Check 4: a gateway that is not registered gets no record, even with a valid signature of its own.
must_serve "check 4"
must_refuse "check 4 (unregistered gateway)" "$gw_dir/unregistered.pem" "$unregistered_account" >/dev/null
log "check 4 (unregistered gateway): the registered gateway was served just before; the unregistered one got 404"

# Check 5: a registered account signing with another key than its registered transport key is refused.
must_serve "check 5"
must_refuse "check 5 (wrong transport key)" "$gw_dir/wrong-transport.pem" "$gw_account" >/dev/null
log "check 5 (wrong transport key): refused with 404 after a good read"

# Check 6: a request whose block is 100 behind the finalized head is refused.
must_serve "check 6"
must_refuse "check 6 (block outside the window)" "$gw_dir/transport.pem" "$gw_account" "-100" >/dev/null
must_serve "check 6, after the refusal"
log "check 6 (block outside the window): refused with 404; a good read followed"

# Check 8: a stopped workload's lease is no longer Active, and its record stops being served.
must_serve "check 8"
OPENINFRA_API_KEY="$api_key" "$E2E_BIN_DIR/workloadctl" stop "$workload_id" >/dev/null 2>&1 \
  || fail "check 8: workloadctl stop did not accept workload $workload_id"
stopped=""
for _ in $(seq 48); do
  out="$(probe "$gw_dir/transport.pem" "$gw_account")"
  if grep -q "^status: 404$" <<<"$out"; then stopped=yes; break; fi
  sleep 5
done
[[ "$stopped" == yes ]] || fail "check 8: lease $lease_id is still served after its workload was stopped (last answer: $out)"
log "check 8 (stopped workload): the record of lease $lease_id is no longer served (404 after a good read)"

# Check 9: the refusals do not say which check refused. An unregistered gateway asking for the
# stopped lease gets the same status and body as a registered gateway asking for that lease.
unregistered_answer="$("$stack_dir/gwtool" probe "$chain_rpc" "https://127.0.0.1:${mailbox_tls_port}" "$stack_dir/mb/ca.crt" \
  "$gw_dir/unregistered.pem" "$unregistered_account" "$lease_id" 2>&1)"
registered_answer="$("$stack_dir/gwtool" probe "$chain_rpc" "https://127.0.0.1:${mailbox_tls_port}" "$stack_dir/mb/ca.crt" \
  "$gw_dir/transport.pem" "$gw_account" "$lease_id" 2>&1)"
grep -q "^status: 404" <<<"$unregistered_answer" || fail "check 9: an unregistered gateway did not get a 404: $unregistered_answer"
[[ "$unregistered_answer" == "$registered_answer" ]] \
  || fail "check 9: the two refusals differ: [$unregistered_answer] against [$registered_answer]"
log "check 9 (no leak): an unregistered gateway and a registered one get the same refusal for lease $lease_id: $(head -1 <<<"$registered_answer")"

log "suite 82: check 7 is not written yet (it needs a lease whose consumer is the wallet, and a running gateway intake)"
