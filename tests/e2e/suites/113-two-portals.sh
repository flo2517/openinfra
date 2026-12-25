#!/usr/bin/env bash
# Suite 113-two-portals: ADR-064 Amendment 2 -- one Provider Agent serving two independent Portals.
#
# Portal A is the stack's Control Plane. Portal B is a second real Control Plane with its own database, its own Redis
# database, its own certificate authority, server name, Agent client key and chain account. The two share only the
# chain and the Agent. Both are told to issue certificates that are due for renewal about a minute after they are
# issued (OPENINFRA_LEAF_CERTIFICATE_TTL), so the suite sees renewals.
#
# Proves, in order:
#   1. one Agent joins both Portals, and a workload from each runs on it;
#   2. neither Portal can read or stop the other's workload, whichever lease the command names, while each reads
#      its own with the same key;
#   3. the Agent renews its certificate with each Portal;
#   4. while Portal B is silent (its container paused), Portal A goes on being served: heartbeats, a renewal, a new
#      workload and its stop; B's workload keeps running;
#   5. once B answers again, it gets heartbeats and a renewal, and each Portal stops its own workload.
#
# NOT covered: a Portal that refuses or lies (only silence); the Agent's log heads and metering at each Portal;
# volumes; two Portals that do not share the operator's CA for the Agent's server certificate (B is given it, as an
# operator would give it to each Portal).
#
# Precondition: the Compose stack is up (`make dev-up`). The suite recreates the Compose Control Plane with the short
# certificate lifetime, stops the Compose Agents, and puts both back on any exit. Ports follow
# OPENINFRA_PORT_OFFSET.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"

require_stack_up postgres redis blockchain-node control-plane docker-socket-proxy
ensure_shared_binaries
ensure_chainverify_tool
command -v openssl >/dev/null || fail "openssl is needed"
command -v xxd >/dev/null || fail "xxd is needed"

# Twelve hours is the Agent's renewal window, so each certificate is due half a minute after it is issued.
leaf_ttl="12h0m30s"
a_port="$(e2e_port CONTROL_PLANE_GRPC_PORT 50051)"
b_port="$(e2e_port E2E_PORTAL_B_GRPC_PORT 50061)"
agent_port="$(e2e_port E2E_TWO_PORTALS_AGENT_PORT 50140)"
chain_rpc_port="$(e2e_port BLOCKCHAIN_RPC_PORT 9944)"
chain_p2p_port="$(e2e_port BLOCKCHAIN_P2P_PORT 30333)"
certs="$repo_root/deployments/local/certs"
# Clients of Portal A (workloadctl) go to its port; .env names the default one.
export CONTROL_PLANE_GRPC_ADDR="127.0.0.1:${a_port}"

test_dir="$(mktemp -d)"
register_cleanup "rm -rf \"$test_dir\""

# --- Portal A: the stack's Control Plane, with the short certificate lifetime ----------------------------------
cp_container() { service_container_id control-plane; }
cp_label() { docker inspect --format "{{index .Config.Labels \"com.docker.compose.$1\"}}" "$(cp_container)"; }
IFS=, read -ra cp_files <<<"$(cp_label project.config_files)"
cp_project="$(cp_label project)"
[[ ${#cp_files[@]} -gt 0 && -n "$cp_project" ]] || fail "cannot read how the Control Plane was started"
cp_compose=(docker compose --env-file "$repo_root/.env" -p "$cp_project")
for file in "${cp_files[@]}"; do cp_compose+=(-f "$file"); done
[[ -z "$(control_plane_env OPENINFRA_LEAF_CERTIFICATE_TTL)" ]] \
  || fail "the stack's Control Plane already issues short certificates: this suite needs the default stack"
# The settings the running Control Plane was given from the shell, so that recreating it changes only the lifetime.
for name in OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED OPENINFRA_EVENT_LOG_EARLIER_SIGNERS \
  OPENINFRA_METERING_COLLECTOR_ENABLED OPENINFRA_METERING_EPOCH \
  FRONTEND_RELEASE_PUBLIC_KEY FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY; do
  export "$name=$(control_plane_env "$name")"
done

recreate_control_plane() { # <certificate lifetime, empty for the default>
  OPENINFRA_LEAF_CERTIFICATE_TTL="$1" "${cp_compose[@]}" up -d --no-deps control-plane >&2 || return 1
  wait_service_healthy control-plane 120
}

# The Compose Agents are stopped, so that the suite's Agent is Portal A's only candidate. Started again last but one,
# once the Control Plane is back to its default.
declare -a stopped_services=()
for svc in provider-agent provider-agent-2 provider-agent-3; do
  "${compose[@]}" ps --status running --services 2>/dev/null | grep -qx "$svc" || continue
  "${compose[@]}" stop "$svc" >/dev/null || fail "could not stop $svc"
  stopped_services+=("$svc")
done
if [[ ${#stopped_services[@]} -gt 0 ]]; then
  register_cleanup "${compose[*]} start ${stopped_services[*]} >/dev/null 2>&1 || true"
  log "stopped for this suite: ${stopped_services[*]} (cleanup starts them again)"
fi
register_cleanup "recreate_control_plane '' || log 'cleanup: the Compose Control Plane was not restored'"
recreate_control_plane "$leaf_ttl" || fail "the Control Plane did not come back with the short certificate lifetime"
[[ "$(control_plane_env OPENINFRA_LEAF_CERTIFICATE_TTL)" == "$leaf_ttl" ]] \
  || fail "the Control Plane was not given the certificate lifetime"
log "Portal A: the Compose Control Plane on 127.0.0.1:$a_port, certificate lifetime $leaf_ttl"

# --- Portal B: a second Control Plane that shares only the chain -----------------------------------------------
b_dir="$test_dir/portal-b"
mkdir -p "$b_dir"
(
  cd "$b_dir"
  openssl req -x509 -newkey ed25519 -nodes -days 30 -subj "/CN=Portal B CA" -keyout ca.key -out ca.crt
  openssl req -newkey ed25519 -nodes -subj "/CN=portal-b" -keyout server.key -out server.csr
  openssl x509 -req -days 30 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt \
    -extfile <(printf 'subjectAltName=DNS:portal-b,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
  openssl req -newkey ed25519 -nodes -subj "/CN=portal-b-agent-client" -keyout client.key -out client.csr
  openssl x509 -req -days 30 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt \
    -extfile <(printf 'extendedKeyUsage=clientAuth\n')
  openssl genpkey -algorithm ED25519 -out bridge-key.pem
  head -c 32 /dev/urandom >bridge-key.pem.mldsa
  chmod 600 ./*.key bridge-key.pem bridge-key.pem.mldsa
) >"$test_dir/portal-b-keys.log" 2>&1 || fail "could not make Portal B's keys: $(tail -n 5 "$test_dir/portal-b-keys.log")"

ed25519_public_hex() { # reads a PEM public key on stdin
  openssl pkey -pubin -outform DER | tail -c 32 | xxd -p -c 64
}
a_key="$(tr -d '[:space:]' <"$certs/portal-public.hex")"
a_account="$(tr -d '[:space:]' <"$certs/bridge-public.hex")"
b_key="$(openssl x509 -in "$b_dir/client.crt" -noout -pubkey | ed25519_public_hex)"
b_account="$(openssl pkey -in "$b_dir/bridge-key.pem" -pubout | ed25519_public_hex)"
for value in "$a_key" "$a_account" "$b_key" "$b_account"; do
  [[ "$value" =~ ^[0-9a-f]{64}$ ]] || fail "a Portal key or account is not 32 bytes of hex"
done

# Portal B's chain account pays its own lease fees.
SUBSTRATE_RPC_URL="http://127.0.0.1:${chain_rpc_port}" \
  "$repo_root/deployments/scripts/fund-dev-providers.sh" "$b_account:portal-b" >"$test_dir/fund.log" 2>&1 \
  || fail "Portal B's account was not funded: $(tail -n 5 "$test_dir/fund.log")"

b_db="portal_b_${RANDOM}${RANDOM}"
b_redis_db=9
psql_exec "CREATE DATABASE $b_db;" >/dev/null || fail "could not create Portal B's database"
register_cleanup "psql_exec 'DROP DATABASE IF EXISTS $b_db WITH (FORCE);' >/dev/null 2>&1 || true; redis_exec -n $b_redis_db FLUSHDB >/dev/null 2>&1 || true"

b_container="$("${cp_compose[@]}" run -d --no-deps \
  -p "127.0.0.1:${b_port}:50051" \
  -v "$b_dir:/run/portal-b:ro" \
  -e "DATABASE_URL=postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@postgres:5432/${b_db}?sslmode=disable" \
  -e "REDIS_URL=redis://redis:6379/${b_redis_db}" \
  -e SUBSTRATE_SIGNER_KEY_FILE=/run/portal-b/bridge-key.pem \
  -e CA_KEY_FILE=/run/portal-b/ca.key \
  -e TLS_CERT_FILE=/run/portal-b/server.crt \
  -e TLS_KEY_FILE=/run/portal-b/server.key \
  -e TLS_CLIENT_CA_FILE=/run/portal-b/ca.crt \
  -e AGENT_CLIENT_TLS_CERT_FILE=/run/portal-b/client.crt \
  -e AGENT_CLIENT_TLS_KEY_FILE=/run/portal-b/client.key \
  -e AGENT_CLIENT_TLS_CA_FILE=/run/openinfra-tls/ca.crt \
  -e "OPENINFRA_LEAF_CERTIFICATE_TTL=$leaf_ttl" \
  control-plane 2>"$test_dir/portal-b-run.err" | tail -n 1)"
[[ "$b_container" =~ ^[0-9a-f]{12,64}$ ]] || fail "Portal B did not start: $b_container $(cat "$test_dir/portal-b-run.err")"
register_cleanup "docker rm -f $b_container >/dev/null 2>&1 || true"
wait_until 60 2 "Portal B listens" controlplane_worker_listens "$b_container" \
  || { docker logs "$b_container" >&2 || true; fail "Portal B never became ready"; }
log "Portal B: a second Control Plane on 127.0.0.1:$b_port, database $b_db"

# Everything a client of Portal B needs, as a prefix: "${b_client[@]}" workloadctl ...
b_client=(env "CONTROL_PLANE_GRPC_ADDR=127.0.0.1:${b_port}" "TLS_CA_FILE=$b_dir/ca.crt" "TLS_SERVER_NAME=portal-b"
  "TLS_CERT_FILE=$b_dir/client.crt" "TLS_KEY_FILE=$b_dir/client.key")

# --- one Agent, two Portals ------------------------------------------------------------------------------------
peer_id="$(blockchain_node_peer_id)" || fail "cannot discover blockchain-node's p2p peer id"
chain_spec_path="$test_dir/chain-spec-dev.json"
export_dev_chain_spec "$chain_spec_path" "/ip4/127.0.0.1/tcp/${chain_p2p_port}/p2p/$peer_id" \
  || fail "chain spec export for openinfra-dev failed"

cat >"$test_dir/control-plane.yaml" <<EOF
control_plane:
  endpoint: https://127.0.0.1:${a_port}
  endpoints: ["https://127.0.0.1:${a_port}", "https://127.0.0.1:${b_port}"]
  portals:
    - account: "${a_account}"
      keys: ["${a_key}"]
      endpoints: ["https://127.0.0.1:${a_port}"]
      server_name: "control-plane"
      ca_file: "${certs}/ca.crt"
    - account: "${b_account}"
      keys: ["${b_key}"]
      endpoints: ["https://127.0.0.1:${b_port}"]
      server_name: "portal-b"
      ca_file: "${b_dir}/ca.crt"
EOF

# set_two_portals <config.yaml> -- its control_plane section replaced by the two Portals, before the join. The key
# file of the single-Portal dev stack cannot be set beside Portal groups.
set_two_portals() {
  awk -v section="$test_dir/control-plane.yaml" '
    /^control_plane:/ { while ((getline line < section) > 0) print line; skip = 1; next }
    skip && /^[^ ]/ { skip = 0 }
    !skip { print }' "$1" >"$1.new" && mv "$1.new" "$1" || return 1
  grep -q '^  portals:$' "$1" || { log "config.yaml: the Portal groups were not written"; return 1; }
  unset OPENINFRA_AGENT_PORTAL_KEYS_FILE
}

zone="e2e-113-$(date +%s)-$RANDOM"
agent_dir="$(mktemp -d)"
provider_id="$(E2E_AGENT_ZONE="$zone" E2E_AGENT_ENROLL=1 E2E_JOIN_TIMEOUT=300 \
  E2E_AGENT_PREPARE_CONFIG=set_two_portals E2E_AGENT_CONFIG_EDIT='unset OPENINFRA_AGENT_PORTAL_KEYS_FILE' \
  start_chain_verify_agent "$agent_dir" "$agent_port" "$chain_spec_path" "$agent_dir/agent.pid")" \
  || fail "the Agent did not join both Portals and start"
log "the Agent $provider_id joined; its log: $agent_dir/start.log"

# --- what each Portal holds ------------------------------------------------------------------------------------
heartbeat_key="openinfra:heartbeat:$provider_id"
# heartbeat_print <redis db> -- a fingerprint of the last heartbeat that Portal keeps, empty when it keeps none.
heartbeat_print() {
  [[ "$(redis_exec -n "$1" EXISTS "$heartbeat_key" | tr -d '[:space:]')" == 1 ]] || return 0
  redis_exec -n "$1" --raw HGET "$heartbeat_key" payload | sha256sum | cut -c1-64
}
new_heartbeat() { # <redis db> <earlier fingerprint>
  local now
  now="$(heartbeat_print "$1")"
  [[ -n "$now" && "$now" != "$2" ]]
}
certificates_a() { psql_exec "SELECT COUNT(*) FROM provider_certificates WHERE provider_id='$provider_id';" | tr -d '[:space:]'; }
certificates_b() { psql_exec_db "$b_db" "SELECT COUNT(*) FROM provider_certificates WHERE provider_id='$provider_id';" | tr -d '[:space:]'; }
more_certificates() { # <a|b> <count seen earlier>
  local now
  now="$("certificates_$1")"
  [[ "$now" =~ ^[0-9]+$ ]] && ((now > $2))
}
workload_column_a() { psql_exec "SELECT $2 FROM workloads WHERE workload_id='$1';" | tr -d '[:space:]'; }
workload_column_b() { psql_exec_db "$b_db" "SELECT $2 FROM workloads WHERE workload_id='$1';" | tr -d '[:space:]'; }
state_is() { [[ "$("workload_column_$1" "$2" state)" == "$3" ]]; } # <a|b> <workload> <state>

wait_until 120 3 "Portal A has a heartbeat" new_heartbeat 0 "" || fail "Portal A never got a heartbeat"
wait_until 120 3 "Portal B has a heartbeat" new_heartbeat "$b_redis_db" "" || fail "Portal B never got a heartbeat"

create_user() { # <label> [env prefix...] -- prints "user_id api_key"
  local label="$1" output user key
  shift
  output="$("$@" "$E2E_BIN_DIR/controlplane-admin" create-user "$label")" || return 1
  user="$(sed -n 's/^user_id: //p' <<<"$output")"
  key="$(sed -n 's/^api_key: //p' <<<"$output" | awk '{print $1}')"
  [[ "$user" =~ ^[0-9a-f-]{36}$ && "$key" =~ ^oiu_[0-9a-f]{64}$ ]] || return 1
  echo "$user $key"
}
read -r a_user a_api_key <<<"$(create_user e2e-two-portals-a env)" || fail "create-user on Portal A failed"
[[ -n "$a_api_key" ]] || fail "create-user on Portal A returned no key"
register_cleanup "psql_exec \"DELETE FROM api_keys WHERE user_id='$a_user'; DELETE FROM users WHERE user_id='$a_user';\" >/dev/null 2>&1 || true"
b_database_url="$(sed "s#/${POSTGRES_DB}\\([?]\\|\$\\)#/${b_db}\\1#" <<<"$DATABASE_URL")"
[[ "$b_database_url" == *"/${b_db}"* ]] || fail "cannot name Portal B's database in DATABASE_URL"
read -r _ b_api_key <<<"$(create_user e2e-two-portals-b env "DATABASE_URL=$b_database_url")" \
  || fail "create-user on Portal B failed"
[[ -n "$b_api_key" ]] || fail "create-user on Portal B returned no key"

if ! wait_until 300 3 "the Agent's on-chain offer is finalized" \
  grep -q "the finalized offer matches this Agent's inventory" "$agent_dir/start.log"; then
  tail -n 40 "$agent_dir/start.log" >&2 || true
  fail "the Agent's offer did not reach the finalized state"
fi

image="registry.k8s.io/pause:3.9"
docker pull -q "$image" >/dev/null
image_ref="$(docker inspect --format='{{index .RepoDigests 0}}' "$image")"

submit_a() {
  local output
  output="$(OPENINFRA_API_KEY="$a_api_key" "$E2E_BIN_DIR/workloadctl" submit "$image_ref" 0.1 64 0 3600 --zone "$zone")" || return 1
  sed -n 's/^workload_id: //p' <<<"$output"
}
submit_b() {
  local output
  output="$(OPENINFRA_API_KEY="$b_api_key" "${b_client[@]}" "$E2E_BIN_DIR/workloadctl" submit "$image_ref" 0.1 64 0 3600 --zone "$zone")" || return 1
  sed -n 's/^workload_id: //p' <<<"$output"
}
stop_a() { OPENINFRA_API_KEY="$a_api_key" "$E2E_BIN_DIR/workloadctl" stop "$1" >/dev/null; }
stop_b() { OPENINFRA_API_KEY="$b_api_key" "${b_client[@]}" "$E2E_BIN_DIR/workloadctl" stop "$1" >/dev/null; }

# running <a|b> <workload> -- waits for RUNNING, on this suite's Agent, with a container that runs.
running() {
  local portal="$1" id="$2" container
  if ! wait_until 180 3 "workload $id of Portal $portal is RUNNING" state_is "$portal" "$id" RUNNING; then
    log "Portal $portal holds: $("workload_column_$portal" "$id" "state || ' ' || COALESCE(error_code,'-') || ' ' || COALESCE(last_error,'-')")"
    tail -n 40 "$agent_dir/start.log" >&2 || true
    return 1
  fi
  [[ "$("workload_column_$portal" "$id" provider_id)" == "$provider_id" ]] \
    || { log "workload $id was placed on another provider"; return 1; }
  container="$("workload_column_$portal" "$id" container_id)"
  [[ -n "$container" ]] && container_running "$container" || { log "workload $id has no running container"; return 1; }
}
container_gone() { ! container_running "$1"; }

a_workload="$(submit_a)" || fail "Portal A did not take the workload"
[[ "$a_workload" =~ ^[0-9a-f-]{36}$ ]] || fail "Portal A returned no workload_id"
register_cleanup "release_workload \"$a_api_key\" \"$a_workload\"; psql_exec \"DELETE FROM workloads WHERE workload_id='$a_workload';\" >/dev/null 2>&1 || true"
running a "$a_workload" || fail "Portal A's workload does not run"

b_workload="$(submit_b)" || fail "Portal B did not take the workload"
[[ "$b_workload" =~ ^[0-9a-f-]{36}$ ]] || fail "Portal B returned no workload_id"
register_cleanup "docker unpause $b_container >/dev/null 2>&1 || true; stop_b \"$b_workload\" 2>/dev/null || true; sleep 10; b_left=\"\$(workload_column_b $b_workload container_id 2>/dev/null)\"; [[ -z \"\$b_left\" ]] || docker rm -f \"\$b_left\" >/dev/null 2>&1 || true"
running b "$b_workload" || fail "Portal B's workload does not run"

a_lease="$(workload_column_a "$a_workload" lease_id)"
b_lease="$(workload_column_b "$b_workload" lease_id)"
a_container_id="$(workload_column_a "$a_workload" container_id)"
b_container_id="$(workload_column_b "$b_workload" container_id)"
[[ "$a_lease" =~ ^[0-9]+$ && "$b_lease" =~ ^[0-9]+$ && "$a_lease" != "$b_lease" ]] \
  || fail "the two workloads do not have a lease each ($a_lease, $b_lease)"
log "part 1 passed: Portal A runs $a_workload (lease $a_lease), Portal B runs $b_workload (lease $b_lease)"

# --- part 2: neither Portal reaches the other's workload -------------------------------------------------------
# The commands go straight to the Agent with the Portal's own client key, as a Portal that wants another's workload
# would send them. The Agent's server certificate is the operator's.
portal_call() { # <a|b> <status|stop|stop-keeping-data> <workload> [lease]
  local cert="$certs/client.crt" key="$certs/client.key"
  [[ "$1" == b ]] && cert="$b_dir/client.crt" key="$b_dir/client.key"
  "$E2E_BIN_DIR/chainverify" portal-call --call "$2" --agent "127.0.0.1:${agent_port}" --workload-id "$3" \
    --lease-id "${4:-}" --tls-cert "$cert" --tls-key "$key" --tls-ca "$certs/ca.crt" --tls-server-name localhost
}
expect_answer() { # <pattern> <portal_call arguments...>
  local pattern="$1" answer
  shift
  answer="$(portal_call "$@" 2>&1)" || fail "Portal $1: the $2 call did not reach the Agent: $answer"
  [[ "$answer" =~ $pattern ]] || fail "Portal $1, $2 of $3 (lease '${4:-}'): expected $pattern, got: $answer"
  log "Portal $1, $2 of $3 (lease '${4:-}'): $answer"
}

# The control: each key is taken as its Portal's, so the refusals below are about whose the workload is.
expect_answer '^CALL_OK state=STATE_RUNNING' a status "$a_workload"
expect_answer '^CALL_OK state=STATE_RUNNING' b status "$b_workload"
for direction in "b $a_workload $a_lease $b_lease" "a $b_workload $b_lease $a_lease"; do
  read -r caller other other_lease own_lease <<<"$direction"
  expect_answer '^CALL_REFUSED (PermissionDenied|NotFound) ' "$caller" status "$other"
  for call in stop stop-keeping-data; do
    # With the lease of the workload, with a lease of the caller's own, and with none.
    expect_answer '^CALL_REFUSED PermissionDenied ' "$caller" "$call" "$other" "$other_lease"
    expect_answer '^CALL_REFUSED (PermissionDenied|FailedPrecondition|InvalidArgument) ' "$caller" "$call" "$other" "$own_lease"
    expect_answer '^CALL_REFUSED FailedPrecondition ' "$caller" "$call" "$other"
  done
done
for id in "$a_container_id" "$b_container_id"; do
  container_running "$id" || fail "a container stopped after the refused commands"
done
expect_answer '^CALL_OK state=STATE_RUNNING' a status "$a_workload"
expect_answer '^CALL_OK state=STATE_RUNNING' b status "$b_workload"
state_is a "$a_workload" RUNNING || fail "Portal A's workload left RUNNING"
state_is b "$b_workload" RUNNING || fail "Portal B's workload left RUNNING"
log "part 2 passed: neither Portal read or stopped the other's workload"

# --- part 3: a certificate renewed with each Portal ------------------------------------------------------------
# One certificate from the join; a second one is a renewal.
wait_until 300 5 "the Agent renews with Portal A" more_certificates a 1 \
  || fail "no renewal with Portal A ($(certificates_a) certificate(s) on record)"
wait_until 300 5 "the Agent renews with Portal B" more_certificates b 1 \
  || fail "no renewal with Portal B ($(certificates_b) certificate(s) on record)"
log "part 3 passed: certificates on record, A: $(certificates_a), B: $(certificates_b)"

# --- part 4: Portal B silent, Portal A served ------------------------------------------------------------------
docker pause "$b_container" >/dev/null || fail "could not pause Portal B"
log "Portal B is silent"
a_certificates="$(certificates_a)"
last_a="$(heartbeat_print 0)"
wait_until 60 3 "Portal A gets a heartbeat while B is silent" new_heartbeat 0 "$last_a" \
  || fail "Portal A got no new heartbeat while B is silent"

second="$(submit_a)" || fail "Portal A did not take a workload while B is silent"
[[ "$second" =~ ^[0-9a-f-]{36}$ ]] || fail "Portal A returned no workload_id"
register_cleanup "release_workload \"$a_api_key\" \"$second\"; psql_exec \"DELETE FROM workloads WHERE workload_id='$second';\" >/dev/null 2>&1 || true"
running a "$second" || fail "Portal A's workload does not start while B is silent"
second_container="$(workload_column_a "$second" container_id)"
stop_a "$second" || fail "Portal A did not take the stop while B is silent"
wait_until 120 3 "workload $second is STOPPED" state_is a "$second" STOPPED \
  || fail "Portal A's workload did not stop while B is silent (state $(workload_column_a "$second" state))"
wait_until 60 2 "its container is gone" container_gone "$second_container" || fail "the stopped container still runs"

wait_until 300 5 "the Agent renews with Portal A while B is silent" more_certificates a "$a_certificates" \
  || fail "no renewal with Portal A while B is silent"
last_a="$(heartbeat_print 0)"
wait_until 60 3 "Portal A still gets heartbeats" new_heartbeat 0 "$last_a" \
  || fail "Portal A's heartbeats stopped while B is silent"
container_running "$b_container_id" || fail "Portal B's workload stopped while B is silent"
container_running "$a_container_id" || fail "Portal A's first workload stopped"
log "part 4 passed: A was served (heartbeats, a workload started and stopped, a renewal) while B was silent"

# --- part 5: B answers again, and each Portal ends its own -----------------------------------------------------
# B's database is read while it is paused: nothing has been added by then.
b_certificates="$(certificates_b)"
last_b="$(heartbeat_print "$b_redis_db")"
docker unpause "$b_container" >/dev/null || fail "could not unpause Portal B"
wait_until 180 3 "Portal B gets a heartbeat again" new_heartbeat "$b_redis_db" "$last_b" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal B got no heartbeat after it answered again"; }
wait_until 900 5 "the Agent renews with Portal B again" more_certificates b "$b_certificates" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "no renewal with Portal B after it answered again"; }
container_running "$b_container_id" || fail "Portal B's workload did not stay running"
wait_until 60 3 "Portal B's workload is RUNNING" state_is b "$b_workload" RUNNING \
  || fail "Portal B holds its workload as $(workload_column_b "$b_workload" state)"

stop_b "$b_workload" || fail "Portal B did not take the stop of its own workload"
wait_until 120 3 "B's workload is STOPPED" state_is b "$b_workload" STOPPED \
  || fail "Portal B's workload did not stop (state $(workload_column_b "$b_workload" state))"
wait_until 60 2 "B's container is gone" container_gone "$b_container_id" || fail "B's container still runs"
container_running "$a_container_id" || fail "stopping B's workload stopped A's"
stop_a "$a_workload" || fail "Portal A did not take the stop of its own workload"
wait_until 120 3 "A's workload is STOPPED" state_is a "$a_workload" STOPPED \
  || fail "Portal A's workload did not stop (state $(workload_column_a "$a_workload" state))"
wait_until 60 2 "A's container is gone" container_gone "$a_container_id" || fail "A's container still runs"
log "part 5 passed: B was served again, and each Portal stopped its own workload"
log "all parts passed"
