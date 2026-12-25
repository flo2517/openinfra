#!/usr/bin/env bash
# Suite 109, step 1 of the own-domain live proof (ADR-082 Amendment 1, v4.0):
# the three local DNSSEC-capable resolvers that the gateway's start check and its votes will use.
#
# It starts them (lib/own-resolvers.sh: nsd with a signed zone, three unbound instances validating
# it, DNS over TLS with a test CA) and checks, over TLS with that CA, that each resolver:
#   1. answers the signed name good.<zone> with NOERROR and the AD flag (it validates);
#   2. answers the broken name bad.<zone> with SERVFAIL (a validator refuses it).
# Both are the start check's two names. It does not touch any stack: no Compose, no chain.
#
# Still to come in this suite (steps 2 to 9 of the proof): the lease that serves TLS under the
# customer's name, the gateway with --own-domain and the three operators, tenantctl declare, open,
# the request through the gateway, status, a second lease, a gateway restart, a key change with
# resign, and withdraw. Not written yet: this step only proves the resolvers.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
. "$repo_root/tests/e2e/lib/common.sh"
. "$repo_root/tests/e2e/lib/own-resolvers.sh"
E2E_SUITE_TAG=109

if [[ -z "${GITHUB_ACTIONS:-}" ]]; then
  fail "suite 109 runs on a CI runner: it installs and starts resolvers, and it must not run beside a developer's stack"
fi

log "installing the DNS tools (nsd, unbound, stunnel4, bind9utils, knot-dnsutils)"
sudo apt-get update -qq >/dev/null 2>&1 || true
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nsd unbound stunnel4 bind9utils knot-dnsutils >/dev/null \
  || fail "could not install the DNS tools"

stack_dir="$(mktemp -d)"
register_cleanup "own_resolvers_stop; rm -rf \"$stack_dir\""
zone="e2e109$RANDOM.example"

own_resolvers_start "$stack_dir/res" "$zone" || fail "the local resolvers did not start (see $stack_dir/res)"
# The gateway checks its DNS-over-TLS resolvers against the system roots (no test flag, verification on).
# The throwaway test CA of this run is added to the runner's system roots for this suite only, and removed
# at the end; the runner is not used by any other suite in this job.
own_trust_test_ca() {
  sudo cp "$own_ca_file" /usr/local/share/ca-certificates/e2e-own-test-ca.crt \
    && sudo update-ca-certificates >/dev/null \
    && openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$own_resolvers_dir/tls.crt" >/dev/null 2>&1
}
own_trust_test_ca || fail "the test CA could not be added to the system roots"
register_cleanup "sudo rm -f /usr/local/share/ca-certificates/e2e-own-test-ca.crt && sudo update-ca-certificates --fresh >/dev/null 2>&1 || true"

check_resolver() {
  local addr="$1" port="$2" server="$3" name="$4" out
  out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="$server" "@$addr" -p "$port" "$name" TXT +dnssec 2>&1)" || true
  printf '%s\n' "$out"
}

for i in 0 1 2; do
  addr="${own_dot_addrs[$i]%:*}"
  port="${own_dot_addrs[$i]#*:}"
  server="${own_server_names[$i]}"
  good="$(check_resolver "$addr" "$port" "$server" "good.$zone")"
  grep -q 'status: NOERROR' <<<"$good" || fail "resolver $addr:$port did not answer good.$zone with NOERROR: $good"
  grep -qiE ';; flags:.* ad( |$)' <<<"$good" || fail "resolver $addr:$port did not set AD for good.$zone (it does not validate): $good"
  bad="$(check_resolver "$addr" "$port" "$server" "bad.$zone")"
  grep -q 'status: SERVFAIL' <<<"$bad" || fail "resolver $addr:$port did not answer bad.$zone with SERVFAIL: $bad"
  log "resolver $addr:$port validates: good.$zone AD, bad.$zone SERVFAIL"
done

log "suite 109 step 1 passed: three DNSSEC-validating resolvers over TLS for zone $zone"

# The shared ingress stack: a pull-mode Agent with a lease of this run's consumer, the mailbox, the
# relay, and the lease active. Step 2 adds the gateway with its own-domain flags on top of it.
. "$repo_root/tests/e2e/lib/ingress-stack.sh"
log "suite 109 setup passed: the lease is active"

# --- the own-domain gateway (step 2): its account, registered; its own intake and its three DNS-over-TLS
# resolvers, the operators named for the gateway's three resolvers, and its check names.
own_intake_port=$((28195 + off))
row_result() { echo "ROW $1 $2: $3"; }
gw9_dir="$stack_dir/gw9"
mkdir -p "$gw9_dir"
openssl genpkey -algorithm ed25519 -out "$gw9_dir/gw-key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$gw9_dir/transport.pem" 2>/dev/null
gw9_account="$(openssl pkey -in "$gw9_dir/gw-key.pem" -pubout -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n')"
openssl pkey -in "$gw9_dir/transport.pem" -pubout -outform DER | tail -c 32 >"$gw9_dir/transport-public.bin"
openssl pkey -in "$gw9_dir/transport.pem" -outform DER | tail -c 32 | od -An -tx1 -v | tr -d ' \n' >"$gw9_dir/transport.seed"
SUBSTRATE_RPC_URL="$chain_rpc" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$gw9_account:suite109-gateway" >/dev/null 2>&1 \
  || fail "could not fund the own-domain gateway"
"$stack_dir/gwtool" register "$chain_rpc" "$gw9_dir/gw-key.pem" "$gw9_dir/transport-public.bin" "127.0.0.1:$own_intake_port" \
  || fail "the own-domain gateway did not register"
gw9_log="$stack_dir/gateway9.log"
"$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw9_account" --transport-key "$gw9_dir/transport.seed" \
  --consumer "$tenant_account" --commitment "$commitment" --mailbox "$mailbox_url" \
  --own-domain --own-addr "127.0.0.1:$own_intake_port" --own-suffix "$zone" \
  --own-dot "127.0.0.1:8530@${own_server_names[0]}" --own-dot "127.0.0.2:8531@${own_server_names[1]}" --own-dot "127.0.0.3:8532@${own_server_names[2]}" \
  --own-operator "127.0.0.1=op-alpha" --own-operator "127.0.0.2=op-beta" --own-operator "127.0.0.3=op-gamma" \
  --own-check-good "good.$zone" --own-check-bad "bad.$zone" --own-state "$stack_dir/own-gateway-state.json" \
  --listen "127.0.0.1:$((gateway_port + 10))" --sni-listen "127.0.0.1:$((gateway_sni_port + 10))" \
  --statement-pins "$stack_dir/statement-pins9.json" --dev-loopback >"$gw9_log" 2>&1 &
gw9_pid=$!
register_cleanup "kill $gw9_pid >/dev/null 2>&1 || true; wait $gw9_pid 2>/dev/null || true"
wait_until 60 1 "the own-domain gateway's intake listens" bash -c "exec 3<>/dev/tcp/127.0.0.1/$own_intake_port" \
  || { tail -n 40 "$gw9_log" >&2; fail "the own-domain gateway's intake did not start"; }
log "own-domain gateway $gw9_account listens on its own intake 127.0.0.1:$own_intake_port"

# --- row 1: a customer's name is declared, its record is published, the three resolvers answer it
genesis9="$(rpc_result '{"jsonrpc":"2.0","id":1,"method":"chain_getBlockHash","params":[0]}' | tr -d '"' | sed 's/^0x//')"
head9="$(finalized_head_number)"
expiry9=$((head9 + 600))
name="shop.$zone"
own_state9="$stack_dir/own-tenant-state"
own_ingress9="$stack_dir/own-ingress.json"
own_intake9="http://127.0.0.1:$own_intake_port"
declare9_out="$("$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" \
  --mailbox "$mailbox_url" --ingress-state "$own_ingress9" --intake "$own_intake9" --lease "$lease" \
  --name "$name" --gateway "$gw9_account" --genesis "$genesis9" --port 8080 --expiry "$expiry9" \
  --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$own_state9" 2>&1)" || true
txt9="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$declare9_out" | head -1)"
if [[ -n "$txt9" ]]; then
  own_publish_txt "_openinfra.$name." "$txt9" || fail "could not publish the record of $name on the resolvers"
  r1_check() {
    local addr port srv out ok=0
    for i in 0 1 2; do
      addr="${own_dot_addrs[$i]%:*}"; port="${own_dot_addrs[$i]#*:}"; srv="${own_server_names[$i]}"
      out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="$srv" "@$addr" -p "$port" "_openinfra.$name" TXT +dnssec 2>&1 || true)"
      grep -qF "$txt9" <<<"$out" && ok=$((ok + 1))
    done
    [[ "$ok" == 3 ]]
  }
  if wait_until 60 2 "the three resolvers to answer the record of $name" r1_check; then
    row_result 1 "name proof" "PASS: $name declared, record $txt9 answered by all three resolvers (validated)"
  else
    row_result 1 "name proof" "FAIL: the three resolvers do not answer the record of $name"
  fi
else
  row_result 1 "name proof" "FAIL: declare printed no record string: $declare9_out"
fi

# --- row 2: the CAA refusal, and a name with no record is not proven
caa_out="$("$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" \
  --mailbox "$mailbox_url" --ingress-state "$own_ingress9" --intake "$own_intake9" --lease "$lease" \
  --name "other.$zone" --gateway "$gw9_account" --genesis "$genesis9" --port 8080 --expiry "$expiry9" \
  --dns 127.0.0.1:5300 --state-dir "$own_state9" 2>&1)" && caa_rc=0 || caa_rc=$?
if [[ "$caa_rc" != 0 ]] && grep -qF -- "--allow-unrestricted-caa" <<<"$caa_out"; then
  row_result 2 "CAA refusal" "PASS: a name with no CAA record is refused without --allow-unrestricted-caa"
else
  row_result 2 "CAA refusal" "FAIL: rc=$caa_rc, output: $(head -c 300 <<<"$caa_out")"
fi
unproven_out="$(kdig +tls +tls-ca="$own_ca_file" +tls-hostname="${own_server_names[0]}" "@${own_dot_addrs[0]%:*}" -p "${own_dot_addrs[0]#*:}" "_openinfra.other.$zone" TXT +dnssec 2>&1 || true)"
if ! grep -q 'v=oi4' <<<"$unproven_out" && grep -q 'status: NXDOMAIN\|ANSWER: 0' <<<"$unproven_out"; then
  row_result 2 "no record" "PASS: other.$zone has no record on DNS, so it is not proven"
else
  row_result 2 "no record" "FAIL: DNS answer: $(head -c 300 <<<"$unproven_out")"
fi
