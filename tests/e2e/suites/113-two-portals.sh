#!/usr/bin/env bash
# Suite 113-two-portals: ADR-064 Amendment 2 -- one Provider Agent serving two independent Portals.
#
# Portal A is the stack's Control Plane. Portal B is a second real Control Plane with its own database, its own Redis
# database, its own certificate authority, server name, Agent client key and chain account. The two share only the
# chain and the Agent. Both are told to issue certificates that are due for renewal about a minute after they are
# issued (OPENINFRA_LEAF_CERTIFICATE_TTL), so the suite sees renewals.
#
# Proves, in order:
#   1. one Agent joins both Portals, and a workload from each runs on it, although B's is first given the lease id
#      A's account holds; each database holds only its own workload's heartbeat entry and signed events;
#   2. neither Portal can read, stop or bill the other's workload, whichever lease the command names, nor delete the
#      other's volume, while each reads and bills its own with the same key;
#   3. the Agent renews its certificate with each Portal;
#   4. while Portal B answers the Agent late (it can still send commands), Portal A gets its heartbeats, a renewal and
#      the signed events of a new workload and of its stop in time, although an event of B's waits undelivered;
#   5. once B's answers arrive again, it gets heartbeats, a renewal and the event that waited;
#   6. the Agent restarts with an event waiting for each Portal, and each Portal then gets its own;
#   7. the Agent rotates its key, joins each Portal again, and both accept it and take a new workload;
#   8. each Portal stops its own workloads, and Portal A deletes its own volume.
#
# "Late" is made by a TCP proxy in front of each Portal, which the Agent reaches it through: a stopped proxy accepts
# and does not answer, and TLS stays end to end.
#
# NOT covered: a Portal that does not bind the join to TLS (a real Control Plane always does; agent-cli's unit test
# holds that the Agent refuses it); a Portal that lies; the Agent's log heads and metering collection at each Portal;
# two Portals that do not share the operator's CA for the Agent's server certificate (B is given it, as an operator
# would give it to each Portal).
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
a_proxy_port="$(e2e_port E2E_PORTAL_A_PROXY_PORT 50151)"
b_proxy_port="$(e2e_port E2E_PORTAL_B_PROXY_PORT 50161)"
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

# The Agent reaches each Portal through a proxy of its own, which part 4 and part 6 stop.
start_proxy() { # <listen port> <Portal port> -- sets last_proxy_pid
  "$E2E_BIN_DIR/chainverify" tcp-proxy --listen "127.0.0.1:$1" --to "127.0.0.1:$2" >>"$test_dir/proxy-$1.log" 2>&1 &
  last_proxy_pid=$!
  register_cleanup "kill -CONT $last_proxy_pid >/dev/null 2>&1 || true; kill $last_proxy_pid >/dev/null 2>&1 || true"
  sleep 1
  kill -0 "$last_proxy_pid" 2>/dev/null || { cat "$test_dir/proxy-$1.log" >&2; return 1; }
}
start_proxy "$a_proxy_port" "$a_port" || fail "Portal A's proxy did not start"
a_proxy="$last_proxy_pid"
start_proxy "$b_proxy_port" "$b_port" || fail "Portal B's proxy did not start"
b_proxy="$last_proxy_pid"

cat >"$test_dir/control-plane.yaml" <<EOF
control_plane:
  endpoint: https://127.0.0.1:${a_proxy_port}
  endpoints: ["https://127.0.0.1:${a_proxy_port}", "https://127.0.0.1:${b_proxy_port}"]
  portals:
    - account: "${a_account}"
      keys: ["${a_key}"]
      endpoints: ["https://127.0.0.1:${a_proxy_port}"]
      server_name: "control-plane"
      ca_file: "${certs}/ca.crt"
    - account: "${b_account}"
      keys: ["${b_key}"]
      endpoints: ["https://127.0.0.1:${b_proxy_port}"]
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

# The environment the Agent runs in: no key file of the single-Portal stack, no shared client identity (each
# Portal issues the Agent its own certificate), and its signed events on, which are off by default.
agent_env_edit='unset OPENINFRA_AGENT_PORTAL_KEYS_FILE TLS_CERT_FILE TLS_KEY_FILE; export OPENINFRA_AGENT_ATTESTATION_ENABLED=true'

zone="e2e-113-$(date +%s)-$RANDOM"
agent_dir="$(mktemp -d)"
provider_id="$(E2E_AGENT_ZONE="$zone" E2E_AGENT_ENROLL=1 E2E_JOIN_TIMEOUT=300 \
  E2E_AGENT_PREPARE_CONFIG=set_two_portals E2E_AGENT_CONFIG_EDIT="$agent_env_edit" \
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
# heartbeat_holds <redis db> <workload> -- whether the heartbeat that Portal keeps counts that workload.
heartbeat_holds() {
  redis_exec -n "$1" --raw HGET "$heartbeat_key" payload | head -c -1 \
    | "$E2E_BIN_DIR/chainverify" agent-active --provider "$provider_id" 2>/dev/null | grep -qxF "$2"
}
# events <a|b> <workload> <event type> -- the Agent's signed entries of that type that Portal holds.
events() {
  local query="SELECT COUNT(*) FROM event_log WHERE subject_type='PROVIDER_ATTESTED' \
    AND subject_id = convert_to('$provider_id:$2','UTF8') AND event_type='$3';"
  if [[ "$1" == a ]]; then psql_exec "$query"; else psql_exec_db "$b_db" "$query"; fi | tr -d '[:space:]'
}
has_event() { [[ "$(events "$1" "$2" "$3")" =~ ^[1-9][0-9]*$ ]]; }
no_event() { [[ "$(events "$1" "$2" "$3")" == 0 ]]; }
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

# Portal A's first workload carries a volume: attached as the row is inserted, so that the Control Plane's own
# dispatch sends it to the Agent.
volume_id="$(cat /proc/sys/kernel/random/uuid)"
project_id="$(cat /proc/sys/kernel/random/uuid)"
volume_name="openinfra-volume-$volume_id"
drop_volume_trigger="DROP TRIGGER IF EXISTS e2e_113_volume ON workloads; DROP FUNCTION IF EXISTS e2e_113_volume();"
psql_exec "INSERT INTO projects (project_id, name) VALUES ('$project_id', 'e2e-113-$project_id');" >/dev/null \
  || fail "could not create the project of the volume"
register_cleanup "psql_exec \"$drop_volume_trigger DELETE FROM projects WHERE project_id='$project_id';\" >/dev/null 2>&1 || true"
# Given on stdin: psql_exec passes its SQL through a second shell, which would expand the function's $$.
"${compose[@]}" exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -q' >/dev/null <<SQL \
  || fail "could not attach a volume to the next workload"
CREATE FUNCTION e2e_113_volume() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN
  INSERT INTO cinder_volumes (volume_id, project_id, name, size_gb, state, attached_workload_id, mount_path)
  VALUES ('$volume_id', '$project_id', 'e2e-113', 1, 'in-use', NEW.workload_id, '/data'); RETURN NEW; END \$\$;
CREATE TRIGGER e2e_113_volume AFTER INSERT ON workloads FOR EACH ROW EXECUTE FUNCTION e2e_113_volume();
SQL
register_cleanup "docker volume rm -f $volume_name >/dev/null 2>&1 || true"

a_workload="$(submit_a)" || fail "Portal A did not take the workload"
[[ "$a_workload" =~ ^[0-9a-f-]{36}$ ]] || fail "Portal A returned no workload_id"
psql_exec "$drop_volume_trigger" >/dev/null || fail "could not drop the volume trigger"
register_cleanup "release_workload \"$a_api_key\" \"$a_workload\"; psql_exec \"DELETE FROM workloads WHERE workload_id='$a_workload';\" >/dev/null 2>&1 || true"
register_cleanup "psql_exec \"DELETE FROM cinder_volumes WHERE volume_id='$volume_id';\" >/dev/null 2>&1 || true"
running a "$a_workload" || fail "Portal A's workload does not run"

# psql_script <database> -- runs the SQL on stdin. psql_exec passes its SQL through a second shell, which would expand
# a function's $$.
psql_script() {
  "${compose[@]}" exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$0" -v ON_ERROR_STOP=1 -q' "$1"
}
# Portal B's first workload is given the lease id of A's workload, which the chain holds for A's account: B has to
# take another one.
psql_script "$b_db" >/dev/null <<SQL || fail "could not give Portal B's next workload a taken lease id"
CREATE FUNCTION e2e_113_taken_lease() RETURNS trigger LANGUAGE plpgsql AS \$\$ BEGIN
  NEW.lease_id := $(workload_column_a "$a_workload" lease_id); RETURN NEW; END \$\$;
CREATE TRIGGER e2e_113_taken_lease BEFORE UPDATE ON workloads FOR EACH ROW
  WHEN (OLD.state = 'SCHEDULING' AND NEW.state = 'LEASE_PENDING') EXECUTE FUNCTION e2e_113_taken_lease();
SQL

b_workload="$(submit_b)" || fail "Portal B did not take the workload"
[[ "$b_workload" =~ ^[0-9a-f-]{36}$ ]] || fail "Portal B returned no workload_id"
register_cleanup "docker unpause $b_container >/dev/null 2>&1 || true; stop_b \"$b_workload\" 2>/dev/null || true; sleep 10; b_left=\"\$(workload_column_b $b_workload container_id 2>/dev/null)\"; [[ -z \"\$b_left\" ]] || docker rm -f \"\$b_left\" >/dev/null 2>&1 || true"
running b "$b_workload" || fail "Portal B's workload does not run"
psql_script "$b_db" >/dev/null <<<'DROP TRIGGER e2e_113_taken_lease ON workloads; DROP FUNCTION e2e_113_taken_lease();' \
  || fail "could not drop the lease id trigger"
docker logs "$b_container" 2>&1 | grep -q 'LEASE_NUMBER_TAKEN' \
  || fail "Portal B's log does not say its lease id was taken"

a_lease="$(workload_column_a "$a_workload" lease_id)"
b_lease="$(workload_column_b "$b_workload" lease_id)"
a_container_id="$(workload_column_a "$a_workload" container_id)"
b_container_id="$(workload_column_b "$b_workload" container_id)"
[[ "$a_lease" =~ ^[0-9]+$ && "$b_lease" =~ ^[0-9]+$ && "$a_lease" != "$b_lease" ]] \
  || fail "the two workloads do not have a lease each ($a_lease, $b_lease)"
log "Portal B was given A's lease id $a_lease, and took $b_lease instead"
docker volume inspect "$volume_name" >/dev/null 2>&1 || fail "Portal A's workload was not given its volume"
for pair in "a $a_workload 0 $b_workload" "b $b_workload $b_redis_db $a_workload"; do
  read -r portal own redis_db other <<<"$pair"
  wait_until 90 3 "Portal $portal's heartbeat counts its workload" heartbeat_holds "$redis_db" "$own" \
    || fail "Portal $portal's heartbeat does not count its own workload"
  ! heartbeat_holds "$redis_db" "$other" || fail "Portal $portal's heartbeat counts the other Portal's workload"
  wait_until 120 3 "Portal $portal holds the signed event of its deploy" has_event "$portal" "$own" RUNNING \
    || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal $portal holds no signed event of its deploy"; }
  no_event "$portal" "$other" RUNNING || fail "Portal $portal holds an event of the other Portal's workload"
done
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
delete_volume_as() { # <a|b> <volume>
  local cert="$certs/client.crt" key="$certs/client.key"
  [[ "$1" == b ]] && cert="$b_dir/client.crt" key="$b_dir/client.key"
  "$E2E_BIN_DIR/chainverify" portal-call --call delete-volume --volume-id "$2" --agent "127.0.0.1:${agent_port}" \
    --tls-cert "$cert" --tls-key "$key" --tls-ca "$certs/ca.crt" --tls-server-name localhost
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
expect_answer "^CALL_OK lease=$a_lease\$" a usage "$a_workload"
expect_answer "^CALL_OK lease=$b_lease\$" b usage "$b_workload"
for direction in "b $a_workload $a_lease $b_lease" "a $b_workload $b_lease $a_lease"; do
  read -r caller other other_lease own_lease <<<"$direction"
  expect_answer '^CALL_REFUSED (PermissionDenied|NotFound) ' "$caller" status "$other"
  expect_answer '^CALL_REFUSED (PermissionDenied|NotFound) ' "$caller" usage "$other"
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
answer="$(delete_volume_as b "$volume_id" 2>&1)" || fail "Portal B's delete-volume did not reach the Agent: $answer"
[[ "$answer" =~ ^CALL_REFUSED\ PermissionDenied\  ]] || fail "Portal B was not refused A's volume: $answer"
docker volume inspect "$volume_name" >/dev/null 2>&1 || fail "A's volume is gone after B's delete"
log "part 2 passed: neither Portal read, stopped or billed the other's workload, and B could not delete A's volume"

# --- part 3: a certificate renewed with each Portal ------------------------------------------------------------
# One certificate from the join; a second one is a renewal.
wait_until 300 5 "the Agent renews with Portal A" more_certificates a 1 \
  || fail "no renewal with Portal A ($(certificates_a) certificate(s) on record)"
wait_until 300 5 "the Agent renews with Portal B" more_certificates b 1 \
  || fail "no renewal with Portal B ($(certificates_b) certificate(s) on record)"
log "part 3 passed: certificates on record, A: $(certificates_a), B: $(certificates_b)"

# submit_only <a|b> -- a new workload of that Portal, its cleanup registered. Sets last_workload.
submit_only() {
  local portal="$1"
  last_workload="$("submit_$portal")" || { log "Portal $portal did not take a workload"; return 1; }
  [[ "$last_workload" =~ ^[0-9a-f-]{36}$ ]] || { log "Portal $portal returned no workload_id"; return 1; }
  if [[ "$portal" == a ]]; then
    register_cleanup "release_workload \"$a_api_key\" \"$last_workload\"; psql_exec \"DELETE FROM workloads WHERE workload_id='$last_workload';\" >/dev/null 2>&1 || true"
  else
    register_cleanup "stop_b \"$last_workload\" 2>/dev/null || true; sleep 5; b_left=\"\$(workload_column_b $last_workload container_id 2>/dev/null)\"; [[ -z \"\$b_left\" ]] || docker rm -f \"\$b_left\" >/dev/null 2>&1 || true"
  fi
}
# wait_started <a|b> <workload> -- waits for it to run. Sets last_container.
wait_started() {
  running "$1" "$2" || return 1
  last_container="$("workload_column_$1" "$2" container_id)"
}
# submit_one <a|b> -- a new workload of that Portal that runs. Sets last_workload and last_container.
submit_one() { submit_only "$1" && wait_started "$1" "$last_workload"; }
# stop_one <a|b> <workload> <container>
stop_one() {
  "stop_$1" "$2" || { log "Portal $1 did not take the stop of $2"; return 1; }
  wait_until 120 3 "workload $2 is STOPPED" state_is "$1" "$2" STOPPED \
    || { log "workload $2 of Portal $1 is $("workload_column_$1" "$2" state)"; return 1; }
  wait_until 60 2 "its container is gone" container_gone "$3" || { log "the container of $2 still runs"; return 1; }
}
heartbeats_go_on() { # <a|b> <redis db>
  local last
  last="$(heartbeat_print "$2")"
  wait_until 60 2 "Portal $1 gets a heartbeat" new_heartbeat "$2" "$last"
}

# --- part 4: Portal B late, Portal A served --------------------------------------------------------------------
# Stopped just after a heartbeat, while B's scheduler still counts the Agent: B can then start a workload, whose
# signed event the Agent cannot deliver.
heartbeats_go_on b "$b_redis_db" || fail "Portal B got no heartbeat before the slow part"
kill -STOP "$b_proxy" || fail "could not stop Portal B's proxy"
log "Portal B's answers no longer arrive"
submit_one b || fail "Portal B's workload does not start while its answers are late"
b_late="$last_workload"
b_late_container="$last_container"
no_event b "$b_late" RUNNING || fail "Portal B got the event: its answers are not held back"

a_certificates="$(certificates_a)"
heartbeats_go_on a 0 || fail "Portal A got no new heartbeat while B is late"
submit_one a || fail "Portal A's workload does not start while B is late"
second="$last_workload"
second_container="$last_container"
wait_until 60 3 "Portal A holds the event of the deploy while B's waits" has_event a "$second" RUNNING \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal A's event waited for Portal B"; }
stop_one a "$second" "$second_container" || fail "Portal A's workload did not stop while B is late"
wait_until 60 3 "Portal A holds the event of the stop" has_event a "$second" STOPPED \
  || fail "Portal A's stop event waited for Portal B"
wait_until 300 5 "the Agent renews with Portal A while B is late" more_certificates a "$a_certificates" \
  || fail "no renewal with Portal A while B is late"
heartbeats_go_on a 0 || fail "Portal A's heartbeats stopped while B is late"
container_running "$b_container_id" || fail "Portal B's workload stopped while B is late"
container_running "$a_container_id" || fail "Portal A's first workload stopped"
no_event b "$b_late" RUNNING || fail "Portal B got its event while its answers were late"
log "part 4 passed: A got heartbeats, events and a renewal while an event of B's waited"

# --- part 5: B's answers arrive again --------------------------------------------------------------------------
b_certificates="$(certificates_b)"
last_b="$(heartbeat_print "$b_redis_db")"
kill -CONT "$b_proxy" || fail "could not continue Portal B's proxy"
wait_until 180 3 "Portal B gets a heartbeat again" new_heartbeat "$b_redis_db" "$last_b" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal B got no heartbeat after it answered again"; }
wait_until 180 3 "Portal B gets the event that waited" has_event b "$b_late" RUNNING \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal B never got the event that waited"; }
no_event a "$b_late" RUNNING || fail "Portal A got the event of B's workload"
wait_until 900 5 "the Agent renews with Portal B again" more_certificates b "$b_certificates" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "no renewal with Portal B after it answered again"; }
container_running "$b_container_id" || fail "Portal B's workload did not stay running"
stop_one b "$b_late" "$b_late_container" || fail "Portal B's second workload did not stop"
log "part 5 passed: B was served again, and got the event that had waited"

# --- part 6: a restart with an event waiting for each Portal ---------------------------------------------------
heartbeats_go_on a 0 || fail "Portal A got no heartbeat before the restart part"
heartbeats_go_on b "$b_redis_db" || fail "Portal B got no heartbeat before the restart part"
kill -STOP "$a_proxy" "$b_proxy" || fail "could not stop the proxies"
# A Portal deploys only while its last heartbeat from the Agent is fresh, and no new one reaches it now: both are
# submitted at once, and the containers are looked for on Docker. Neither Portal may see its workload RUNNING before
# the restart, since each waits for the lease to be active and its next try needs a heartbeat.
container_of() { docker ps -q --no-trunc --filter "label=openinfra.workload_id=$1"; }
has_container() { [[ -n "$(container_of "$1")" ]]; }
submit_only a || fail "Portal A did not take a workload before the restart"
a_pending="$last_workload"
submit_only b || fail "Portal B did not take a workload before the restart"
b_pending="$last_workload"
wait_until 90 1 "a container for Portal A's workload" has_container "$a_pending" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal A's workload does not start before the restart"; }
wait_until 90 1 "a container for Portal B's workload" has_container "$b_pending" \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal B's workload does not start before the restart"; }
a_pending_container="$(container_of "$a_pending")"
b_pending_container="$(container_of "$b_pending")"
no_event a "$a_pending" RUNNING && no_event b "$b_pending" RUNNING || fail "an event arrived while both were late"

stop_agent() {
  local pid
  pid="$(cat "$agent_dir/agent.pid")"
  kill "$pid" || return 1
  wait_until 60 1 "the Agent to exit" bash -c "! kill -0 $pid 2>/dev/null || grep -q '^State:.Z' /proc/$pid/status"
}
start_agent_again() { # <name of the log it replaces>
  cp "$agent_dir/start.log" "$agent_dir/$1"
  E2E_AGENT_CONFIG_EDIT="$agent_env_edit" launch_agent "$agent_dir" "$agent_dir/agent.pid"
}
stop_agent || fail "the Agent did not stop"
start_agent_again start-first.log || fail "the Agent did not start again"
sleep 10
no_event a "$a_pending" RUNNING && no_event b "$b_pending" RUNNING || fail "an event arrived while both were late"
kill -CONT "$a_proxy" "$b_proxy" || fail "could not continue the proxies"
wait_started a "$a_pending" || fail "Portal A's workload from before the restart does not run"
[[ "$last_container" == "$a_pending_container" ]] || fail "Portal A's workload got another container over the restart"
wait_started b "$b_pending" || fail "Portal B's workload from before the restart does not run"
[[ "$last_container" == "$b_pending_container" ]] || fail "Portal B's workload got another container over the restart"
wait_until 180 3 "Portal A gets its event after the restart" has_event a "$a_pending" RUNNING \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal A never got the event that waited over the restart"; }
wait_until 180 3 "Portal B gets its event after the restart" has_event b "$b_pending" RUNNING \
  || { tail -n 40 "$agent_dir/start.log" >&2 || true; fail "Portal B never got the event that waited over the restart"; }
no_event a "$b_pending" RUNNING && no_event b "$a_pending" RUNNING || fail "a Portal got the other's event"
for id in "$a_container_id" "$b_container_id" "$a_pending_container" "$b_pending_container"; do
  container_running "$id" || fail "a container did not stay over the restart"
done
log "part 6 passed: after the restart each Portal got the event that had waited for it, and no other"

# --- part 7: a key rotation, after which both Portals accept the Agent -----------------------------------------
agent_chain_account="$(cd "$agent_dir" && "$E2E_BIN_DIR/agent-cli" account)" \
  || fail "could not read the Agent's chain account"
SUBSTRATE_RPC_URL="http://127.0.0.1:${chain_rpc_port}" "$repo_root/deployments/scripts/fund-dev-providers.sh" \
  "$agent_chain_account:suite113-rotation" >/dev/null || fail "could not top up the provider's account"
stop_agent || fail "the Agent did not stop before the rotation"
rotate_out="$(cd "$agent_dir" && env -u OPENINFRA_AGENT_PORTAL_KEYS_FILE -u TLS_CERT_FILE -u TLS_KEY_FILE \
  "$E2E_BIN_DIR/agent-cli" rotate-key 2>&1)" || fail "agent-cli rotate-key failed: $rotate_out"
grep -q "^Rotated: the provider account $agent_chain_account is now signed for by the key " <<<"$rotate_out" \
  || fail "rotate-key did not report a new key: $rotate_out"
start_agent_again start-before-rotation.log || fail "the Agent did not start after the rotation"
joined_each_again() { [[ "$(grep -c "joined again: the new certificate is stored" "$agent_dir/start.log")" -ge 2 ]]; }
wait_until 600 5 "the Agent to join both Portals again" joined_each_again \
  || { grep -iE 'join|refus|reject|error|certificate' "$agent_dir/start.log" | tail -n 60 >&2 || true
       fail "the rotated Agent did not join both Portals again (see $agent_dir/start.log)"; }
heartbeats_go_on a 0 || fail "Portal A accepts no heartbeat of the rotated Agent"
heartbeats_go_on b "$b_redis_db" || fail "Portal B accepts no heartbeat of the rotated Agent"
submit_one a || fail "Portal A's workload does not start after the rotation"
a_rotated="$last_workload"
a_rotated_container="$last_container"
submit_one b || fail "Portal B's workload does not start after the rotation"
b_rotated="$last_workload"
b_rotated_container="$last_container"
wait_until 180 3 "Portal A holds the event signed with the new key" has_event a "$a_rotated" RUNNING \
  || fail "Portal A holds no event of the deploy after the rotation"
wait_until 180 3 "Portal B holds the event signed with the new key" has_event b "$b_rotated" RUNNING \
  || fail "Portal B holds no event of the deploy after the rotation"
log "part 7 passed: the rotated Agent joined each Portal again, and each took a new workload"

# --- part 8: each Portal ends its own --------------------------------------------------------------------------
stop_one b "$b_workload" "$b_container_id" || fail "Portal B's first workload did not stop"
container_running "$a_container_id" || fail "stopping B's workload stopped A's"
stop_one b "$b_pending" "$b_pending_container" || fail "Portal B's workload from before the restart did not stop"
stop_one b "$b_rotated" "$b_rotated_container" || fail "Portal B's last workload did not stop"
stop_one a "$a_rotated" "$a_rotated_container" || fail "Portal A's last workload did not stop"
stop_one a "$a_pending" "$a_pending_container" || fail "Portal A's workload from before the restart did not stop"
stop_one a "$a_workload" "$a_container_id" || fail "Portal A's first workload did not stop"
wait_until 60 3 "Portal A holds the event of its first stop" has_event a "$a_workload" STOPPED \
  || fail "Portal A holds no event of the stop"
no_event b "$a_workload" STOPPED || fail "Portal B holds an event of A's stop"
docker volume inspect "$volume_name" >/dev/null 2>&1 || fail "A's volume went with its workload"
answer="$(delete_volume_as b "$volume_id" 2>&1)" || fail "Portal B's delete-volume did not reach the Agent: $answer"
[[ "$answer" =~ ^CALL_REFUSED\ PermissionDenied\  ]] || fail "Portal B was not refused A's stopped volume: $answer"
answer="$(delete_volume_as a "$volume_id" 2>&1)" || fail "Portal A's delete-volume did not reach the Agent: $answer"
[[ "$answer" =~ ^CALL_OK\ success=true ]] || fail "Portal A could not delete its own volume: $answer"
! docker volume inspect "$volume_name" >/dev/null 2>&1 || fail "A's volume is still there after its delete"
log "part 8 passed: each Portal stopped its own workloads, and A deleted its own volume"
log "all parts passed"
