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
# --- the customer's HTTPS image (row 3): the certificate and key are made now, for this run only. The
# test registry runs on 127.0.0.1:5000 (Docker takes plain HTTP for 127.0.0.0/8 by default); the base
# image and the registry are pinned by digest. The image is pushed to that registry and used by digest.
own_tls_name="shop.$zone"
tls_build_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$tls_build_dir\""
openssl req -newkey ed25519 -nodes -keyout "$tls_build_dir/tls.key" -out "$tls_build_dir/tls.csr" \
  -subj "/CN=$own_tls_name" 2>/dev/null || fail "could not make the customer's key"
openssl x509 -req -in "$tls_build_dir/tls.csr" -CA "$own_resolvers_dir/ca.crt" -CAkey "$own_resolvers_dir/ca.key" \
  -CAcreateserial -days 2 -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$own_tls_name") \
  -out "$tls_build_dir/tls.crt" 2>/dev/null || fail "could not sign the customer's certificate"
chmod 0644 "$tls_build_dir/tls.key"  # the image's user must read it; the key lives only in this run's image
cat >"$tls_build_dir/default.conf" <<'NGINX'
server {
  listen 8443 ssl;
  server_name _;
  ssl_certificate /etc/nginx/tls/tls.crt;
  ssl_certificate_key /etc/nginx/tls/tls.key;
  location / {
    default_type text/plain;
    return 200 "shop-tls-page\n";
  }
}
NGINX
cat >"$tls_build_dir/Dockerfile" <<'DOCKER'
FROM nginxinc/nginx-unprivileged@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e
COPY tls.crt tls.key /etc/nginx/tls/
COPY default.conf /etc/nginx/conf.d/default.conf
DOCKER
registry_name="e2e109-registry-$$"
docker run -d --rm --name "$registry_name" -p 127.0.0.1:5000:5000 \
  registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373 >/dev/null \
  || fail "could not start the test registry"
register_cleanup "docker rm -f $registry_name >/dev/null 2>&1 || true"
wait_until 30 1 "the test registry to answer" curl -s -o /dev/null --fail http://127.0.0.1:5000/v2/ \
  || fail "the test registry does not answer on 127.0.0.1:5000"
tls_ref="127.0.0.1:5000/e2e109-shop:$$"
docker build -q -t "$tls_ref" "$tls_build_dir" >/dev/null || fail "could not build the customer's image"
docker push -q "$tls_ref" >/dev/null || fail "could not push the customer's image"
tls_image="$(docker inspect --format='{{index .RepoDigests 0}}' "$tls_ref" 2>/dev/null)"
[[ "$tls_image" == 127.0.0.1:5000/e2e109-shop@sha256:* ]] || fail "the customer's image has no digest: $tls_image"
export E2E_WORKLOAD_IMAGE="$tls_image"
log "the customer's image is $tls_image (certificate for $own_tls_name, made for this run)"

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
gw9_start() {
  "$stack_dir/gateway" --enable --chain "$chain_rpc" --account "$gw9_account" --transport-key "$gw9_dir/transport.seed" \
    --consumer "$tenant_account" --commitment "$commitment" --mailbox "$mailbox_url" \
    --own-domain --own-addr "127.0.0.1:$own_intake_port" --own-suffix "$zone" \
    --own-dot "127.0.0.1:8530@${own_server_names[0]}" --own-dot "127.0.0.2:8531@${own_server_names[1]}" --own-dot "127.0.0.3:8532@${own_server_names[2]}" \
    --own-operator "127.0.0.1=op-alpha" --own-operator "127.0.0.2=op-beta" --own-operator "127.0.0.3=op-gamma" \
    --own-check-good "good.$zone" --own-check-bad "bad.$zone" --own-state "$stack_dir/own-gateway-state.json" \
    --listen "127.0.0.1:$((gateway_port + 10))" --sni-listen "127.0.0.1:$((gateway_sni_port + 10))" \
    --statement-pins "$stack_dir/statement-pins9.json" --dev-loopback >>"$gw9_log" 2>&1 &
  gw9_pid=$!
}
gw9_start
register_cleanup 'kill $gw9_pid >/dev/null 2>&1 || true; wait $gw9_pid 2>/dev/null || true'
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
  --name "$name" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$expiry9" \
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
  --name "other.$zone" --gateway "$gw9_account" --genesis "$genesis9" --port 8443 --expiry "$expiry9" \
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

# --- row 3: the customer's TLS page through the gateway, by its name (the gateway passes TLS through)
tls_sni_port=$((gateway_sni_port + 10))
tls_body=""
tls_page_ok() {
  tls_body="$(curl -s --max-time 15 --cacert "$own_ca_file" --resolve "$own_tls_name:$tls_sni_port:127.0.0.1" \
    "https://$own_tls_name:$tls_sni_port/" || true)"
  [[ "$tls_body" == "shop-tls-page" ]]
}
if wait_until 150 5 "the TLS page of $own_tls_name through the gateway" tls_page_ok; then
  row_result 3 "TLS page" "PASS: https://$own_tls_name answers through the gateway, certificate checked against the test CA, body shop-tls-page"
else
  row_result 3 "TLS page" "FAIL: body was '$tls_body'; gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
fi

# --- row 4: renewal. The same name with a later expiry is a new revision: its record is published, and the page
# still answers through the gateway (the gateway moves to the new declaration).
declare9() {
  "$stack_dir/tenantctl" own-domain declare --wallet "$tenant_seed" --chain "$chain_rpc" --mailbox "$mailbox_url" \
    --ingress-state "$own_ingress9" --intake "$own_intake9" --lease "$lease" --name "$name" --gateway "$gw9_account" \
    --genesis "$genesis9" --port 8443 --expiry "$1" --dns 127.0.0.1:5300 --allow-unrestricted-caa --state-dir "$own_state9" 2>&1
}
renew_out="$(declare9 $((expiry9 + 300)))" && renew_rc=0 || renew_rc=$?
txt_renew="$(grep -o 'v=oi4 h=[0-9a-f]*' <<<"$renew_out" | head -1)"
if [[ "$renew_rc" == 0 && -n "$txt_renew" ]]; then
  own_publish_txt "_openinfra.$name." "$txt_renew" || fail "could not publish the renewed record of $name"
  if wait_until 150 5 "the TLS page after the renewal" tls_page_ok; then
    row_result 4 renewal "PASS: renewed to a later expiry (record $txt_renew); the page still answers"
  else
    row_result 4 renewal "FAIL: the page after the renewal is '$tls_body'; gateway log tail: $(tail -n 3 "$gw9_log" | tr '\n' ' ')"
  fi
else
  row_result 4 renewal "FAIL: declare rc=$renew_rc, output: $(head -c 300 <<<"$renew_out")"
fi

# --- row 5: two leases for one name. Not run here: the shared stack starts one lease and one relay port;
# a second lease needs its own replica group and relay, which suite 109 does not start yet.
row_result 5 "two leases" "NOT RUN: the shared stack starts one lease; a second lease needs its own group and relay port"

# --- row 6: withdrawal of the lease and its names. The page is gone, and it stays gone after the gateway restarts.
tls_page_gone() {
  tls_body="$(curl -s --max-time 15 --cacert "$own_ca_file" --resolve "$own_tls_name:$tls_sni_port:127.0.0.1" \
    "https://$own_tls_name:$tls_sni_port/" || true)"
  [[ "$tls_body" != "shop-tls-page" ]]
}
wd_out="$("$stack_dir/tenantctl" own-domain withdraw-lease --wallet "$tenant_seed" --genesis "$genesis9" \
  --chain "$chain_rpc" --lease "$lease" --mailbox "$mailbox_url" --ingress-state "$own_ingress9" \
  --intake "$own_intake9" --state-dir "$own_state9" 2>&1)" && wd_rc=0 || wd_rc=$?
if [[ "$wd_rc" == 0 ]] && wait_until 150 5 "the page of $own_tls_name to be gone after the withdrawal" tls_page_gone; then
  kill "$gw9_pid" 2>/dev/null || true
  wait "$gw9_pid" 2>/dev/null || true
  gw9_start
  wait_until 60 1 "the restarted own-domain gateway's intake" bash -c "exec 3<>/dev/tcp/127.0.0.1/$own_intake_port" \
    || fail "the restarted own-domain gateway did not listen"
  # A negative check has no condition to wait for: the page must stay gone for a window after the restart.
  sleep 60
  if tls_page_gone; then
    row_result 6 withdrawal "PASS: the lease and its name are withdrawn (page gone), and still gone after a gateway restart"
  else
    row_result 6 withdrawal "FAIL: the page is back after the gateway restart: '$tls_body'"
  fi
else
  row_result 6 withdrawal "FAIL: withdraw-lease rc=$wd_rc: $(head -c 300 <<<"$wd_out"); the page body is '$tls_body'"
fi
