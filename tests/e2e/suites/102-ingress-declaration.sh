#!/usr/bin/env bash
# Suite 102: the tenant's ingress declaration (ADR-069 Amendment 5, section 3a), run for real on the
# native Compose stack up to the declaration, and written through to the request, so that only the
# Agent's side of the last hop has to be plugged in:
#   1. the tenant's wallet submits a workload (no Control Plane in the path); a PULL-mode Agent deploys it;
#   2. a real gateway runs with --consumer set to the tenant's account, its intake is loopback;
#   3. the tenant declares the route through the lease's mailbox slot, then the gateway's intake gets
#      the same signed declaration (the mailbox write and the intake step are both played for real);
#   4. the slot shows the declaration, and the intake answers 202/204;
#   5. the tenant withdraws it (a later revision whose expiry is the finalized head);
#   6. another wallet is not the lease's consumer: its declaration for the same lease is refused.
#
# Steps 7 to 9 run the HTTP request through the gateway, its checks, and the request after the
# withdrawal, which must be refused. Every refusal is recognised by its own cause, not by "not 200".
#
# Units: a declaration's expiry is a block number. The relay line the Agent receives carries its
# not_after in Unix seconds, which is a different number; do not pass the block number there.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
. "$repo_root/tests/e2e/lib/common.sh"
. "$repo_root/tests/e2e/lib/relay-user.sh"

require_stack_up blockchain-node

# Refuse to run on a stack that is not an e2e stack: Florian's own stack is Compose project
# "openinfra" and must not be touched by a suite. The project is read from the blockchain-node
# container that publishes the RPC port this run uses. Allowed: "openinfra-e2e", or
# "openinfra-<offset>" for a non-zero OPENINFRA_PORT_OFFSET, or the name in E2E_ALLOWED_PROJECT.
# A CI runner (GITHUB_ACTIONS set) runs its own stack and is always allowed.
# The shared stack: the Agent, the mailbox, the relay and the lease (lib/ingress-stack.sh).
. "$repo_root/tests/e2e/lib/ingress-stack.sh"

# --- the gateway: its account and transport key, registered, then running ---
gw_dir="$stack_dir/gw"
mkdir -p "$gw_dir"
openssl genpkey -algorithm ed25519 -out "$gw_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw_dir/transport.pem" 2>/dev/null
gw_account="$(openssl pkey -in "$gw_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw_dir/transport-public.bin"
openssl pkey -in "$gw_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw_account:suite102-gateway" >/dev/null 2>&1 \
  || fail "could not fund the gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw_dir/gw-key.pem" "$gw_dir/transport-public.bin" "127.0.0.1:28190" \
  || fail "the gateway did not register"

gateway_log="$stack_dir/gateway.log"
"$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw_account" --transport-key "$gw_dir/transport.seed" \
  --consumer "$tenant_account" --commitment "$commitment" \
  --intake "127.0.0.1:${intake_port}" --listen 127.0.0.1:${gateway_port} --sni-listen 127.0.0.1:${gateway_sni_port} \
  --mailbox "$mailbox_url" --dev-loopback --statement-pins "$stack_dir/statement-pins.json" >"$gateway_log" 2>&1 &
gateway_pid=$!
register_cleanup "kill $gateway_pid >/dev/null 2>&1 || true; wait $gateway_pid 2>/dev/null || true"
wait_until 60 1 "the gateway's intake listens" bash -c "exec 3<>/dev/tcp/127.0.0.1/${intake_port}" \
  || { tail -n 40 "$gateway_log" >&2; fail "the gateway's intake did not start"; }

# --- the declarations (steps 1 to 6) ----------------------------------------
genesis="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' | tr -d '"' | sed 's/^0x//')"
head_number="$(finalized_head_number)"
expiry=$((head_number + 600))      # a block number, at most one day (28800 blocks) past the head
tenant_state="$stack_dir/tenant-state.json"  # the tenant's record of its slots; it holds no key
intake_url="http://127.0.0.1:${intake_port}"
ingress() { "$stack_dir/tenantctl" ingress "$@" 2>&1; }

declare_out="$(ingress declare --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$tenant_state" --genesis "$genesis" \
  --gateway "$gw_account" --label shop --port 8080 --expiry "$expiry")" \
  || fail "declare was not accepted: $declare_out"
grep -qE "gateway intake answered (204|202)" <<<"$declare_out" || fail "declare: unexpected answer: $declare_out"
log "declare: $(grep 'gateway intake answered' <<<"$declare_out")"

slots_out="$(ingress show --mailbox "$mailbox_url" --lease "$lease" --state "$tenant_state")" \
  || fail "show refused the slots the mailbox holds: $slots_out"
grep -q "$gw_account" <<<"$slots_out" || fail "show: the slot does not name the gateway: $slots_out"
log "show: the mailbox slot holds the declaration for gateway $gw_account"

# The Agent publishes the lease's record once the relay serves the lease (its slot read and publication
# take up to about 40 s). Wait on that condition: the record held by the mailbox, not a fixed sleep.
# The record route answers only a registered gateway's signed read (ADR-069 Amendment 3), so an unsigned
# GET cannot prove the record. The mailbox logs "lease endpoint record stored" when it accepts a PUT.
record_is_held() { grep -q "lease endpoint record stored lease_id=$1 " "$mailbox_log"; }
wait_until 90 2 "the mailbox to hold lease $lease's endpoint record" record_is_held "$lease" \
  || { grep -E "ingress|relay|lease record|a line is set|nothing listens" "$stack_dir/agent-start.log" | tail -n 20 >&2; fail "the mailbox never held lease $lease's record"; }
log "the mailbox holds lease $lease's record"
echo "PROOF record_held lease=$lease"
echo "PROOF agent: $(grep -E 'a line is set|nothing listens|lease record' "$stack_dir/agent-start.log" | tail -n 2 | tr '\n' ' ')"

# --- steps 7 and 8: the request through the gateway reaches the container, and the checks -------
# The plain listener routes to the live route of the group (the lease's route, no host name needed).
body="$stack_dir/response.body"
# The gateway routes once its next refresh reads the held record (about 10 s): wait on the 200 itself.
route_answers_200() { [[ "$(curl -s -o "$body" -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)" == "200" ]]; }
wait_until 90 3 "the gateway to route the request to the container" route_answers_200 || true
code="$(curl -s -o "$body" -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)"
if [[ "$code" != "200" ]]; then
  tail -n 60 "$gateway_log" >&2; tail -n 40 "$stack_dir/relay.log" >&2; tail -n 60 "$agent_dir/start.log" >&2
  fail "the request through the gateway answered $code, not 200"
fi
grep -qi "nginx" "$body" || fail "the request answered 200 but the body is not the container's page"
grep -q "gateway" "$gateway_log" || true
log "request 1 through the gateway: HTTP 200, body from the container ($(grep -oi '<title>[^<]*' "$body" | head -1))"
echo "PROOF request=200 body_title=$(grep -oi '<title>[^<]*' "$body" | head -1)"
# Pin check (ADR-069 CF7, CF11): the statement pin the gateway wrote holds the same composite-key fingerprint
# that the Agent logged for the signed lease record. Both come from the same key; neither is trusted alone.
pinned_fp="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["pins"][0]["fingerprint_hex"] if d.get("pins") else "")' "$stack_dir/statement-pins.json" 2>/dev/null || true)"
record_fp="$(grep -o 'lease record key fingerprint.*' "$stack_dir/agent-start.log" | grep -o 'fingerprint=[0-9a-f]*' | tail -n 1 | cut -d= -f2)"
echo "PROOF pin_fingerprint=$pinned_fp record_fingerprint=$record_fp"
[[ -n "$pinned_fp" && "$pinned_fp" == "$record_fp" ]] || fail "the gateway's pin ($pinned_fp) does not hold the fingerprint of the signed lease record ($record_fp)"
echo "PROOF gateway_route: $(grep -E 'routed to provider|statement key pinned' "$stack_dir/gateway.log" | tail -n 2 | tr '\n' ' ')"
echo "PROOF gateway_log: $(grep -iE 'open|route|target' "$gateway_log" | tail -n 3 | tr '\n' ' ')"
echo "PROOF relay_log: $(tail -n 3 "$stack_dir/relay.log" | tr '\n' ' ')"

# --- step 5: the withdrawal (a later revision whose expiry is the finalized head)
withdraw_out="$(ingress withdraw --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$tenant_state" --genesis "$genesis" \
  --gateway "$gw_account")" || fail "withdraw was refused: $withdraw_out"
grep -qE "gateway intake answered (204|202)" <<<"$withdraw_out" || fail "withdraw: the gateway did not record the withdrawal: $withdraw_out"
log "withdraw: $(grep 'gateway intake answered' <<<"$withdraw_out")"

# --- step 9: after the withdrawal the same request is refused (no 200) ------
sleep 5
# The gateway cuts the route once a finalized block and its refresh have seen the withdrawal (ADR-069
# Amendment 3: within 2 finalized blocks and one refresh): wait on the refusal itself, not a fixed sleep.
# The gateway's own answer for a lease with no route: it closes the connection without an HTTP answer
# (curl prints 000) and logs "no routable replica". Both are checked, and the process must still be
# alive, so a gateway that died cannot pass as a refusal.
# One line per minute and reason (CF23): a refusal counts as its line or as the minute's count.
no_route_count() {
  local lines counts
  lines="$(grep -c 'connection closed, no routable replica' "$gateway_log" 2>/dev/null || true)"
  counts="$(grep -c 'more no-replica refusals' "$gateway_log" 2>/dev/null || true)"
  echo $((lines + counts))
}
no_route_before="$(no_route_count)"
route_no_route() {
  curl -s -o /dev/null --max-time 20 "http://127.0.0.1:${gateway_port}/" || true
  [[ "$(no_route_count)" -gt "$no_route_before" ]]
}
wait_until 150 5 "the gateway to log no route after the withdrawal" route_no_route \
  || fail "the gateway did not log 'no routable replica' after the withdrawal"
withdrawn_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "http://127.0.0.1:${gateway_port}/" || true)"
[[ "$withdrawn_code" == "000" ]] || fail "after the withdrawal the gateway answered $withdrawn_code, not a closed connection (000)"
kill -0 "$gateway_pid" 2>/dev/null || fail "the gateway process is not alive after the withdrawal"
log "after the withdrawal the gateway closed the connection (000), logged no route, and is alive"

# --- step 6: another wallet is not the lease's consumer ---------------------
other_seed="$stack_dir/other.key"
head -c 32 /dev/urandom >"$other_seed" && chmod 600 "$other_seed"
other_state="$stack_dir/other-state.json"
# The gateway writes one line per refusal reason and minute and counts the rest; the count is
# written when the minute ends (CF23). A refusal is therefore seen as its own line or in that count.
consumer_refusals() {
  local lines counts
  lines="$(grep -c "intake refused a declaration for lease $lease: the key is not the lease's consumer" "$gateway_log" || true)"
  counts="$(grep -c "more the key is not the lease's consumer refusals" "$gateway_log" || true)"
  echo $((lines + counts))
}
# Barrier 1: tenantctl's own consumer check refuses the other wallet, and sends nothing.
other_refusals_before="$(consumer_refusals)"
other_out="$(ingress declare --wallet "$other_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
  --intake "$intake_url" --lease "$lease" --state "$other_state" --genesis "$genesis" \
  --gateway "$gw_account" --label shop --port 8080 --expiry "$expiry")" \
  && fail "a declaration by another wallet was accepted: $other_out"
grep -qF "the wallet is not this lease's consumer: nothing is sent" <<<"$other_out" \
  || fail "tenantctl did not refuse the other wallet on its own check: $other_out"
log "tenantctl refused the other wallet's declaration for lease $lease before sending anything"

# Barrier 2: the gateway's own consumer check. The suite's helper (a Go test in tenantctl, which
# suite102_intake_test.go defines) signs the declaration as tenantctl does and posts it straight to
# the intake. The control goes first: the real consumer's signed request with revision 1, which the
# withdrawal has already passed. It must be refused for the revision, not the consumer, so a
# well-formed request is shown to reach the revision check before the other wallet's request is judged.
suite102_intake() { # $1 wallet, $2 revision, $3 the status the intake must answer
  (cd "$repo_root/control-plane" && SUITE102_WALLET="$1" SUITE102_INTAKE="$intake_url" \
    SUITE102_LEASE="$lease" SUITE102_REVISION="$2" SUITE102_EXPIRY="$expiry" \
    SUITE102_GATEWAY="$gw_account" SUITE102_GENESIS="$genesis" SUITE102_WANT="$3" \
    go test ./cmd/tenantctl -run '^TestSuite102Intake$' -count=1 -v)
}
revision_refusals() {
  local lines counts
  lines="$(grep -cF "intake refused a declaration for lease $lease: revision is not newer than the last recorded" "$gateway_log" || true)"
  counts="$(grep -cF "more revision is not newer than the last recorded, or the store is broken refusals" "$gateway_log" || true)"
  echo $((lines + counts))
}
control_revisions_before="$(revision_refusals)"
control_out="$(suite102_intake "$tenant_seed" 1 409 2>&1)" \
  || fail "the consumer's own signed control (revision 1) was not answered 409 by the intake: $control_out"
revision_refusal_logged() { [[ "$(revision_refusals)" -gt "$control_revisions_before" ]]; }
wait_until 90 5 "the gateway to log the revision refusal of the control for lease $lease" revision_refusal_logged \
  || fail "the control was refused, but the gateway did not log a revision refusal for lease $lease: $control_out"
log "control: the consumer's signed request was refused as a stale revision, so it is well formed"

# The other wallet, signed and sent straight to the intake: the gateway's consumer check refuses it.
other_refusals_before="$(consumer_refusals)"
other_intake_out="$(suite102_intake "$other_seed" 2 409 2>&1)" \
  || fail "the intake did not answer 409 to the other wallet's signed declaration: $other_intake_out"
consumer_refusal_logged() { [[ "$(consumer_refusals)" -gt "$other_refusals_before" ]]; }
wait_until 90 5 "the gateway to log the consumer refusal for lease $lease" consumer_refusal_logged \
  || fail "the gateway did not log the consumer refusal for lease $lease"
log "a declaration by another wallet for lease $lease: refused by the gateway's consumer check (409)"

log "suite 102: steps 1 to 9 passed on lease $lease"
