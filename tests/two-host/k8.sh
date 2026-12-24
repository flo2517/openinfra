#!/usr/bin/env bash
# The K8 rows of tests/e2e/suites/99-mesh.sh across two machines. Run it on host
# A; host B is driven over ssh. No Control Plane, no database: A runs the chain
# node, one mailbox and provider A, B runs provider B. Each provider is an Agent
# and its mesh helper, as processes.
#
# Read docs/mesh-two-host-test.md before the first run. Both machines must be
# dedicated to the test: it refuses to start beside workloads it did not make.
#
#   k8.sh build                       build the binaries on host A
#   k8.sh check --peer U@B --a-address IP --b-address IP [--private]
#   k8.sh run   (the same options) [--rows k8] [--keep]
#   k8.sh down  --peer U@B            stop and remove everything a run left
#
#   --private   the two addresses are not public ones (LAN, VPN): turns on the
#               development switches that accept them
#   --rows k8   stop after row 3, the kill test's K8 row
#   --keep      leave everything running after the rows ("down" removes it)
#
# Environment: TWO_HOST_DIR (same path on both, /var/tmp/openinfra-two-host),
# TWO_HOST_BIN (where "build" puts the binaries), TWO_HOST_SSH (the ssh command).
# TWO_HOST_USERSPACE_WG=1 is for a machine without the WireGuard module, with a
# helper built for wireguard-go: it is how the script was tried, not a test of K8.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
W="${TWO_HOST_DIR:-/var/tmp/openinfra-two-host}"
built="${TWO_HOST_BIN:-/var/tmp/openinfra-two-host-bin}"
read -ra ssh_command <<<"${TWO_HOST_SSH:-ssh -o BatchMode=yes -o ConnectTimeout=10}"
RUN=/run/openinfra-two-host
node_p2p=30333
node_rpc=9944
mailbox_port=28099
agent_grpc=50131
mesh_first=51900
mesh_last=51939
image_tag="docker.io/nginxinc/nginx-unprivileged:alpine"
# As in suite 99: from a finalized leave to the peer being gone, and so on.
REVOKE_BOUND=25
UNREACHABLE_BOUND=210
SILENT_HELPER_BOUND=150
STALE_BOUND=150
network="e2e-k8"

log() { printf '%s two-host: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }
usage() { sed -n '8,19p' "${BASH_SOURCE[0]}" >&2; exit 2; }

command_name="${1:-}"
[[ -n "$command_name" ]] || usage
shift
peer="" private=0 rows=all keep=0
declare -a address=("" "")
while (($#)); do
  case "$1" in
    --peer) peer="$2"; shift 2 ;;
    --a-address) address[0]="$2"; shift 2 ;;
    --b-address) address[1]="$2"; shift 2 ;;
    --private) private=1; shift ;;
    --rows) rows="$2"; shift 2 ;;
    --keep) keep=1; shift ;;
    *) usage ;;
  esac
done

# --- the two machines ---------------------------------------------------------
# on M command...: run on machine M (0 = here, 1 = host B). Never reads stdin.
on() {
  local m="$1"
  shift
  if ((m == 0)); then
    "$@" </dev/null
  else
    printf '%q ' "$@" | "${ssh_command[@]}" "$peer" bash -s
  fi
}
declare -a as_root_prefix=("" "")
# Words of the prefix are split on purpose.
asroot() {
  local m="$1"
  shift
  # shellcheck disable=SC2086
  on "$m" ${as_root_prefix[$m]} "$@"
}
put() { # local-file machine remote-path mode
  if (($2 == 0)); then
    install -m "$4" "$1" "$3"
  else
    "${ssh_command[@]}" "$peer" "umask 077 && cat >$(printf '%q' "$3") && chmod $4 $(printf '%q' "$3")" <"$1"
  fi
}
reach() { # both machines answer, and whether each needs sudo
  [[ -n "$peer" ]] || usage
  on 1 true || fail "cannot reach $peer over ssh"
  local m
  for m in 0 1; do
    [[ "$(on "$m" id -u)" == 0 ]] || as_root_prefix[m]="sudo -n"
    asroot "$m" true || fail "machine $m: sudo needs a password; this script needs passwordless sudo"
  done
}

# A process this run started: its pid and log stay in $W.
start() { # machine name root(0|1) command...
  local m="$1" name="$2" root="$3" prefix=""
  shift 3
  ((root == 0)) || prefix="${as_root_prefix[$m]}"
  # shellcheck disable=SC2086,SC2016
  on "$m" $prefix bash -c 'cd "$1" || exit 1; name=$2; shift 2
    nohup "$@" >"$name.log" 2>&1 </dev/null & echo $! >"$name.pid"' _ "$W" "$name" "$@"
}
# Only a process whose command line names this run's directory is signalled.
stop() { # machine name
  # shellcheck disable=SC2016
  asroot "$1" bash -c 'file="$1/$2.pid"; [ -s "$file" ] || exit 0; pid=$(cat "$file")
    line=$(tr "\0" " " 2>/dev/null <"/proc/$pid/cmdline") || line=""
    case "$line" in *"$1"/*) ;; *) rm -f "$file"; exit 0 ;; esac
    kill "$pid" 2>/dev/null
    for i in $(seq 1 60); do [ -d "/proc/$pid" ] || break; grep -q "^State:.*Z" "/proc/$pid/status" 2>/dev/null && break; sleep 0.5; done
    if [ "$i" = 60 ]; then kill -9 "$pid" 2>/dev/null; fi
    rm -f "$file"' _ "$W" "$2"
}
wait_until() { # seconds interval description command...
  local limit="$1" interval="$2" what="$3" end
  shift 3
  end=$((SECONDS + limit))
  until "$@"; do
    ((SECONDS < end)) || { log "not within ${limit}s: $what"; return 1; }
    sleep "$interval"
  done
}

# --- state: what "down" has to undo ---------------------------------------------
remember() { echo "$*" >>"$W/state"; }
remembered() { grep -qxF -- "$*" "$W/state" 2>/dev/null; }

# --- build ---------------------------------------------------------------------
build() {
  local tool
  for tool in cargo go; do command -v "$tool" >/dev/null || fail "$tool is not installed"; done
  mkdir -p "$built"
  local agent_target node_target
  agent_target="${CARGO_TARGET_DIR:-$repo_root/provider-agent/target}"
  node_target="${CARGO_TARGET_DIR:-$repo_root/blockchain/target}"
  log "building the Agent and the mesh helper"
  cargo build --release --manifest-path "$repo_root/provider-agent/Cargo.toml" -p agent-cli -p agent-mesh
  # fast-governance: a development chain, where a vote takes a few blocks.
  log "building the chain node (long)"
  cargo build --release --manifest-path "$repo_root/blockchain/Cargo.toml" -p openinfra-node --features fast-governance
  install -m 0755 "$agent_target/release/agent-cli" "$agent_target/release/openinfra-mesh-helper" \
    "$node_target/release/openinfra-node" "$built/"
  log "building the Go tools"
  for tool in mailbox tenantctl controlplane-admin networkvalidator; do
    go build -C "$repo_root/control-plane" -o "$built/$tool" "./cmd/$tool"
  done
  log "binaries in $built"
}

# --- check ---------------------------------------------------------------------
need() { # machine command...
  local m="$1" name
  shift
  for name in "$@"; do
    # shellcheck disable=SC2016
    asroot "$m" bash -c 'PATH=$PATH:/usr/sbin:/sbin command -v "$1" >/dev/null' _ "$name" ||
      fail "machine $m: $name is not installed"
  done
}
check() {
  reach
  [[ -n "${address[0]}" && -n "${address[1]}" ]] || fail "--a-address and --b-address are both needed"
  local m name
  for name in agent-cli openinfra-mesh-helper openinfra-node mailbox tenantctl controlplane-admin networkvalidator; do
    [[ -x "$built/$name" ]] || fail "$built/$name is missing: run '$0 build' first"
  done
  need 0 curl openssl xxd go python3 tcpdump
  for m in 0 1; do
    need "$m" docker ip wg nft iptables ss
    on "$m" docker info >/dev/null || fail "machine $m: this user cannot use Docker"
    on "$m" test ! -e "$W" || fail "machine $m: $W exists: an earlier run? '$0 down' removes it"
    asroot "$m" test ! -e "$RUN" || fail "machine $m: $RUN exists: an earlier run? '$0 down' removes it"
    [[ -z "$(on "$m" docker ps -aq --filter name=openinfra-)" ]] ||
      fail "machine $m has openinfra containers: it must be dedicated to the test"
    # shellcheck disable=SC2016
    [[ -n "$(on "$m" bash -c 'ip route show default')" ]] ||
      fail "machine $m has no default route: the Agent's isolation probe needs one"
    if [[ "${TWO_HOST_USERSPACE_WG:-}" != 1 ]]; then
      asroot "$m" ip link add oiw-check type wireguard 2>/dev/null ||
        fail "machine $m: the kernel has no WireGuard"
      asroot "$m" ip link del oiw-check
    fi
  done
  local port busy
  busy="$(asroot 0 ss -Hltn)"
  for port in $node_p2p $node_rpc $mailbox_port; do
    ! grep -q ":$port\$" <<<"$(awk '{print $4}' <<<"$busy")" || fail "host A: TCP port $port is in use"
  done
  for m in 0 1; do
    busy="$(asroot "$m" ss -Hlun | awk '{print $4}')"
    ! grep -qE ":(519[0-3][0-9])\$" <<<"$busy" ||
      fail "machine $m: a UDP port between $mesh_first and $mesh_last is in use"
    busy="$(asroot "$m" ss -Hltn | awk '{print $4}')"
    ! grep -q ":$agent_grpc\$" <<<"$busy" ||
      fail "machine $m: TCP port $agent_grpc is in use"
  done
  log "both machines are ready"
}

# The development chain's block producer is //Alice, a public key: for as long
# as the run lasts, the node's and the mailbox's ports answer host B only.
# A table of this script's own, so that `down` can take it away whole.
close_ports() {
  local ports="tcp dport { $node_p2p, $mailbox_port }"
  asroot 0 nft add table inet openinfra_two_host
  asroot 0 nft 'add chain inet openinfra_two_host input { type filter hook input priority -10 ; }'
  asroot 0 nft "add rule inet openinfra_two_host input iifname != lo meta nfproto ipv4 ip saddr != ${address[1]} $ports drop"
  asroot 0 nft "add rule inet openinfra_two_host input iifname != lo meta nfproto ipv6 $ports drop"
}

# --- down ------------------------------------------------------------------------
save_logs() {
  local dir="$1" m name
  mkdir -p "$dir"
  for m in 0 1; do
    for name in node mailbox agent helper; do
      # Logs only: no key or configuration file leaves $W.
      on "$m" cat "$W/$name.log" >"$dir/$m-$name.log" 2>/dev/null || rm -f "$dir/$m-$name.log"
    done
  done
  log "logs saved in $dir"
}
down() {
  reach
  local m id uuid host
  asroot 0 test -e "$W/state" || log "no state on host A: removing what a run would have made"
  stop 0 capture
  for m in 0 1; do stop "$m" agent; done
  for m in 0 1; do
    asroot "$m" iptables -D INPUT -p udp --dport "$mesh_first:$mesh_last" \
      -m comment --comment openinfra-two-host -j DROP 2>/dev/null || true
  done
  # The workloads this run submitted, by their ids, and nothing else.
  while read -r _ host uuid <&3; do
    for id in $(on "$host" docker ps -aq --filter "name=openinfra-$uuid"); do
      on "$host" docker rm -f -v "$id" >/dev/null || log "machine $host: container $id stays"
    done
  done 3< <(grep '^workload ' "$W/state" 2>/dev/null || true)
  for m in 0 1; do
    stop "$m" helper
    asroot "$m" rm -rf "$RUN"
  done
  stop 0 mailbox
  stop 0 node
  # After the two processes it keeps others away from.
  asroot 0 nft delete table inet openinfra_two_host 2>/dev/null || true
  for m in 0 1; do
    if remembered "network-made $m"; then
      on "$m" docker network rm openinfra-isolated >/dev/null 2>&1 || true
    fi
    if remembered "policy-made $m"; then
      asroot "$m" nft delete table inet openinfra_isolation 2>/dev/null || true
    fi
  done
  for m in 1 0; do
    if asroot "$m" test -e "$W/.two-host-run"; then
      asroot "$m" rm -rf "$W"
    fi
  done
  log "everything the run made is removed (Docker images stay)"
}

case "$command_name" in
  build) build; exit 0 ;;
  check) check; exit 0 ;;
  down) down; exit 0 ;;
  run) ;;
  *) usage ;;
esac

# --- run -----------------------------------------------------------------------
check
logs_dir="${TWO_HOST_LOGS:-$PWD/two-host-logs-$(date -u +%Y%m%dT%H%M%S)}"
for m in 0 1; do
  on "$m" mkdir -p "$W/bin" "$W/agent" "$W/cap"
  on "$m" chmod 700 "$W"
  on "$m" touch "$W/.two-host-run"
done
: >"$W/state"
finish() {
  local status=$?
  trap - EXIT INT TERM
  save_logs "$logs_dir" || true
  if ((keep)); then
    log "--keep: everything is left running; '$0 down --peer $peer' removes it"
  else
    down || log "down failed: run it again"
  fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT TERM

install -m 0755 "$built"/{agent-cli,openinfra-mesh-helper,openinfra-node,mailbox,tenantctl,controlplane-admin,networkvalidator} "$W/bin/"
for name in agent-cli openinfra-mesh-helper; do put "$built/$name" 1 "$W/bin/$name" 0755; done
# The Agents and the helpers need these; pulled now so no step waits on a registry.
on 0 docker pull -q "$image_tag" >/dev/null || fail "host A cannot pull $image_tag"
image="$(on 0 docker inspect --format '{{index .RepoDigests 0}}' "$image_tag")"
probe_image="$(sed -n '/fn default_isolation_probe_image/,/^}/s/.*"\([a-z]*@sha256:[0-9a-f]*\)".*/\1/p' \
  "$repo_root/provider-agent/crates/agent-core/src/lib.rs")"
[[ -n "$probe_image" ]] || fail "cannot read the Agent's isolation probe image"
for m in 0 1; do
  on "$m" docker pull -q "$image" >/dev/null || fail "machine $m cannot pull $image"
  on "$m" docker pull -q "$probe_image" >/dev/null || fail "machine $m cannot pull $probe_image"
done

# --- the chain, on host A ------------------------------------------------------
# Development keys, kept between runs like a development stack's.
keys="$repo_root/deployments/local"
"$repo_root/deployments/scripts/generate-dev-certs.sh" >"$W/certs.log" 2>&1 ||
  { cat "$W/certs.log" >&2; fail "the development keys were not made"; }
export OPENINFRA_DEV_SUDO_PUBLIC_KEY_FILE="$keys/chain/sudo-public.hex"
export OPENINFRA_DEV_BRIDGE_PUBLIC_KEY_FILE="$keys/chain/bridge-public.hex"
export OPENINFRA_DEV_FUNDER_PUBLIC_KEY_FILE="$keys/chain/funder-public.hex"
export OPENINFRA_DEV_GOVERNANCE_MEMBERS_FILE="$keys/chain/governance-members.hex"
rpc="http://127.0.0.1:$node_rpc"
export SUBSTRATE_RPC_URL="$rpc"
rpc_call() { # method
  curl -sf -m 5 -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[]}" "$rpc"
}
mkdir -p "$W/node/chains/openinfra-dev/network"
"$W/bin/openinfra-node" key generate-node-key --file "$W/node/chains/openinfra-dev/network/secret_ed25519" \
  >"$W/certs.log" 2>&1 || { cat "$W/certs.log" >&2; fail "no node key"; }
"$W/bin/openinfra-node" key insert --base-path "$W/node" --chain openinfra-dev --scheme sr25519 --suri //Alice --key-type aura
"$W/bin/openinfra-node" key insert --base-path "$W/node" --chain openinfra-dev --scheme ed25519 --suri //Alice --key-type gran
close_ports
start 0 node 0 "$W/bin/openinfra-node" --chain openinfra-dev --alice --force-authoring \
  --base-path "$W/node" --listen-addr "/ip4/0.0.0.0/tcp/$node_p2p" --rpc-port "$node_rpc" --no-prometheus
node_up() { rpc_call system_health >/dev/null 2>&1; }
wait_until 60 2 "the chain node's RPC" node_up || { tail -20 "$W/node.log" >&2; fail "the chain node did not start"; }
peer_id="$(sed -n 's/.*Local node identity is: \([A-Za-z0-9]*\).*/\1/p' "$W/node.log" | tail -1)"
[[ -n "$peer_id" ]] || fail "the node printed no peer id"
"$repo_root/deployments/scripts/export-agent-chain-spec.sh" --chain openinfra-dev \
  --node-bin "$W/bin/openinfra-node" --boot-node "/ip4/${address[0]}/tcp/$node_p2p/p2p/$peer_id" \
  --out "$W/chain-spec.json" >"$W/spec.log" 2>&1 || { cat "$W/spec.log" >&2; fail "no chain spec"; }
on 1 timeout 10 bash -c "</dev/tcp/${address[0]}/$node_p2p" ||
  fail "host B cannot open ${address[0]}:$node_p2p (firewall on host A?)"

# --- the mailbox, on host A ------------------------------------------------------
# A lease names it on chain (plain http, as on-chain mailbox addresses are), and
# what it holds is sealed and signed end to end.
start 0 mailbox 0 "$W/bin/mailbox" --chain "$rpc" --listen "0.0.0.0:$mailbox_port" \
  --max-leases 64 --sweep-secs 10 --peer-records
mailbox_url="http://${address[0]}:$mailbox_port"
put "$W/chain-spec.json" 1 "$W/chain-spec.json" 0644
# Lease 1 need not exist: any HTTP answer will do.
mailbox_answers() { curl -s -o /dev/null -m 5 "$mailbox_url/envelopes/1"; }
wait_until 20 1 "the mailbox at $mailbox_url, from host A itself" mailbox_answers || fail "the mailbox never answered"
on 1 timeout 10 bash -c "</dev/tcp/${address[0]}/$mailbox_port" ||
  fail "host B cannot open ${address[0]}:$mailbox_port (firewall on host A?)"

# --- funds, validators, on-chain scheduling ---------------------------------------
fund() { # account:label [stake fee]
  PROVIDER_STAKE="${2:-1000}" FEE_FLOAT="${3:-100}" "$repo_root/deployments/scripts/fund-dev-providers.sh" "$1" \
    >>"$W/fund.log" 2>&1 || { tail -20 "$W/fund.log" >&2; fail "funding $1 failed"; }
}
declare -a validator_keys=()
for name in validator validator-2 validator-3; do
  key="$keys/validators/$name-key.pem"
  validator_keys+=(--validator-key "$key")
  fund "$(tr -d '[:space:]' <"$keys/validators/$name-public.hex"):$name" 2000 500
  registered=0
  for _ in $(seq 1 10); do
    VALIDATOR_SIGNER_KEY_FILE="$key" "$W/bin/networkvalidator" register 2000 >>"$W/fund.log" 2>&1 || true
    sleep 6
    if VALIDATOR_SIGNER_KEY_FILE="$key" "$W/bin/networkvalidator" status >/dev/null 2>&1; then
      registered=1
      break
    fi
  done
  ((registered)) || { tail -20 "$W/fund.log" >&2; fail "$name did not register"; }
done
"$W/bin/controlplane-admin" set-on-chain-scheduling --enable "${validator_keys[@]}" >>"$W/fund.log" 2>&1 ||
  { tail -20 "$W/fund.log" >&2; fail "on-chain scheduling is not on"; }
log "chain, mailbox and three validators ready"

# --- two providers --------------------------------------------------------------
zone_suffix="$(date +%s)"
declare -a zones=("k8a-$zone_suffix" "k8b-$zone_suffix")
configure_agent() { # dir zone chain-spec private(0|1)
  set -e
  cd "$1"
  ../bin/agent-cli init --chain-spec "$3" >/dev/null
  set_line() { # key value
    sed -i "s|^  $1: .*|  $1: $2|" config.yaml
    grep -qxF "  $1: $2" config.yaml || { echo "config.yaml: $1 was not set" >&2; exit 1; }
  }
  sed -i "s|^  listen_address: 127.0.0.1:50052$|  listen_address: 127.0.0.1:50131|" config.yaml
  grep -qxF "  listen_address: 127.0.0.1:50131" config.yaml || { echo "config.yaml: listen_address was not set" >&2; exit 1; }
  set_line state_path "$1/.openinfra-state"
  set_line zone "'$2'"
  if [ "$4" = 1 ]; then set_line allow_non_public_locators_dev true; fi
}
helper_env() { # machine
  echo "OPENINFRA_MESH_SOCKET=$RUN/mesh/sock/mesh.sock"
  echo "OPENINFRA_MESH_AGENT_UID=$(on "$1" id -u)"
  echo "OPENINFRA_MESH_AGENT_GID=$(on "$1" id -g)"
  echo "OPENINFRA_MESH_PORTS=$mesh_first-$mesh_last"
}
start_agent() { # machine mesh(true|false)
  local m="$1"
  local -a env_of=(
    "OPENINFRA_MESH_ENABLED=$2"
    "OPENINFRA_MESH_HELPER_SOCKET=$RUN/mesh/sock/mesh.sock"
    "OPENINFRA_MESH_PORTS=$((mesh_first + m * 20))-$((mesh_first + m * 20 + 19))"
    "OPENINFRA_MESH_ENDPOINT=${address[$m]}"
    "OPENINFRA_AGENT_ALLOW_UNENFORCED_DISK_QUOTA_DEV=true"
  )
  ((private == 0)) || env_of+=("OPENINFRA_MESH_ALLOW_NON_PUBLIC_DEV=true")
  # agent-cli reads its configuration from the directory it is started in.
  start "$m" agent 0 env "${env_of[@]}" bash -c 'cd "$1" && exec "$2" --dev start' _ "$W/agent" "$W/bin/agent-cli"
}
in_agent_log() { on "$1" grep -qE "$2" "$W/agent.log"; }
agent_cli() { # machine arguments...
  local m="$1"
  shift
  # shellcheck disable=SC2016
  on "$m" bash -c 'cd "$1" && shift && exec "$@"' _ "$W/agent" "$W/bin/agent-cli" "$@"
}
declare -a account=("" "")
for m in 0 1; do
  if asroot "$m" nft list table inet openinfra_isolation >/dev/null 2>&1; then
    log "machine $m already has the isolation table: it is replaced, and left there afterwards"
  else
    remember "policy-made $m"
  fi
  asroot "$m" "$W/bin/agent-cli" network-policy apply >/dev/null || fail "machine $m refused the isolation policy"
  on "$m" docker network inspect openinfra-isolated >/dev/null 2>&1 || remember "network-made $m"
  asroot "$m" install -d -m 0755 "$RUN" "$RUN/mesh"
  mapfile -t helper_vars < <(helper_env "$m")
  start "$m" helper 1 env "${helper_vars[@]}" "$W/bin/openinfra-mesh-helper"
  wait_until 30 1 "the helper's socket on machine $m" on "$m" test -S "$RUN/mesh/sock/mesh.sock" ||
    { on "$m" tail -20 "$W/helper.log" >&2; fail "the mesh helper did not start on machine $m"; }
  on "$m" bash -c "$(declare -f configure_agent); configure_agent \"\$@\"" _ "$W/agent" "${zones[$m]}" \
    "$W/chain-spec.json" "$private" ||
    fail "machine $m: the Agent's configuration was not written"
  account[m]="$(agent_cli "$m" account)"
  [[ "${account[$m]}" =~ ^[0-9a-f]{64}$ ]] || fail "machine $m: no account"
  fund "${account[$m]}:provider-$m"
  # It reads the chain through its own light client, so this also proves
  # that host B reaches the chain.
  agent_cli "$m" register >"$W/register-$m.log" 2>&1 || { cat "$W/register-$m.log" >&2; fail "machine $m did not register"; }
  "$W/bin/controlplane-admin" verify-provider "${account[$m]}" "${validator_keys[@]}" >>"$W/fund.log" 2>&1 ||
    { tail -20 "$W/fund.log" >&2; fail "machine $m was not verified"; }
  start_agent "$m" true
  wait_until 60 2 "agent $m's mesh controller" in_agent_log "$m" "the mesh controller is running" ||
    { on "$m" tail -20 "$W/agent.log" >&2; fail "agent $m did not start its mesh controller"; }
  wait_until 180 3 "agent $m's encryption key" in_agent_log "$m" \
    "encryption key published on chain|already carries this Agent's encryption key" ||
    fail "agent $m never published its encryption key"
  # Said once the offer and its zone are both finalized.
  wait_until 300 5 "agent $m's on-chain offer" in_agent_log "$m" "the finalized offer matches this Agent's inventory" ||
    { on "$m" grep -iE "offer|warn|error" "$W/agent.log" | tail -20 >&2; fail "agent $m's offer never landed"; }
  log "provider $m ready in zone ${zones[$m]}"
done

# --- tenants and workloads -------------------------------------------------------
new_tenant() { # name
  head -c 32 /dev/urandom >"$W/$1.key"
  chmod 600 "$W/$1.key"
  fund "$("$W/bin/tenantctl" account --wallet "$W/$1.key"):$1"
}
new_tenant tenant
new_tenant other

declare -A lease=() cont=() overlay=() host=()
running() { [[ -n "$(on "$1" docker ps -q --filter "name=openinfra-$2")" ]]; }
in_container() { # name command...
  local name="$1"
  shift
  on "${host[$name]}" docker exec "${cont[$name]}" "$@"
}
submit() { # name tenant machine
  local workload out="$W/submit-$1.log"
  workload="$(cat /proc/sys/kernel/random/uuid)"
  host[$1]="$3"
  remember "workload $3 $workload"
  "$W/bin/tenantctl" submit --wallet "$W/$2.key" --chain "$rpc" \
    --mailboxes "$mailbox_url" --image "$image" --workload-id "$workload" \
    --cpu-millicores 250 --ram-mb 128 --storage-gb 1 --zone "${zones[$3]}" \
    --duration-blocks 20000 --wait-secs 180 >"$out" 2>&1 || { cat "$out" >&2; fail "tenantctl submit failed for $1"; }
  lease[$1]="$(sed -n 's/^lease: *//p' "$out" | head -1)"
  wait_until 300 3 "workload $1" running "$3" "$workload" ||
    { on "$3" grep -iE "warn|error" "$W/agent.log" | tail -20 >&2; fail "workload $1 never ran"; }
  cont[$1]="$(on "$3" docker ps -q --filter "name=openinfra-$workload" | head -1)"
  on "$3" docker exec -u 0 "${cont[$1]}" sh -c "echo nonce-$1-$workload >/usr/share/nginx/html/nonce" ||
    fail "cannot write $1's nonce"
  log "workload $1: lease ${lease[$1]} on machine $3"
}
nonce_of() { in_container "$1" cat /usr/share/nginx/html/nonce; }
fetches() { # from to: the other's content, not only a connection
  local got
  got="$(in_container "$1" wget -q -T 3 -O - "http://${overlay[$2]}:8080/nonce" 2>/dev/null)" || return 1
  [[ "$got" == "$(nonce_of "$2")" ]]
}
cut_off() { ! fetches "$1" "$2"; }
netns() { # name command...: in that workload's network namespace
  local name="$1" pid
  shift
  pid="$(on "${host[$name]}" docker inspect -f '{{.State.Pid}}' "${cont[$name]}")"
  asroot "${host[$name]}" nsenter -t "$pid" -n "$@"
}
mesh_links() { # name: its WireGuard interfaces (tun with wireguard-go)
  local kind=wireguard
  [[ "${TWO_HOST_USERSPACE_WG:-}" != 1 ]] || kind=tun
  netns "$1" ip -o link show type "$kind" | awk -F'[:@] *' '{print $2}'
}
interfaces() { mesh_links "$1" | grep -c . || true; }
peers() {
  local link count=0
  for link in $(mesh_links "$1"); do
    count=$((count + $(netns "$1" wg show "$link" peers | grep -c . || true)))
  done
  echo "$count"
}
is() { [[ "$($1 "$2")" == "$3" ]]; }
mesh() { "$W/bin/tenantctl" mesh "$@" --chain "$rpc"; }
join() { # name tenant
  local out slot
  out="$(mesh add --wallet "$W/$2.key" --network "$network" --lease-id "${lease[$1]}")" ||
    fail "mesh add failed for $1"
  slot="$(sed -n 's/.*slot \([0-9]*\).*/\1/p' <<<"$out")"
  [[ "$slot" =~ ^[0-9]+$ ]] || fail "no slot in: $out"
  overlay[$1]="10.254.0.$((slot + 1))"
}
leave() { mesh remove --wallet "$W/tenant.key" --lease-id "${lease[$1]}" >/dev/null || fail "mesh remove failed for $1"; }
shows() { # machine workload state: what "agent-cli status" says there
  local status
  # shellcheck disable=SC2016
  status="$(on "$1" env OPENINFRA_MESH_ENABLED=true bash -c 'cd "$1" && exec "$2" status' _ "$W/agent" "$W/bin/agent-cli")"
  grep -q "peer lease ${lease[$2]}: $3" <<<"$status"
}
dump_and_fail() {
  local m
  for m in 0 1; do
    on "$m" bash -c "grep -iE 'mesh|peer' '$W/agent.log' | tail -15; tail -10 '$W/helper.log'" >&2 || true
  done
  fail "$1"
}

submit a tenant 0
submit b tenant 1
submit n tenant 0 # joins nothing
submit o other 0  # another tenant, a network of the same name

# --- row 1 -----------------------------------------------------------------------
for w in a b n o; do
  is interfaces "$w" 0 || fail "row 1: workload $w has a mesh interface before any network"
done
log "row 1  no network, no mesh interface: PASS"

# --- row 2 (C1) ------------------------------------------------------------------
capture_start() { # name
  start 0 capture 1 tcpdump -Z root -i any -U -s 0 -w "$W/cap/$1.pcap"
  sleep 3
}
capture_stop() { sleep 2; stop 0 capture; }
bridge_a="$(on 0 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${cont[a]}")"
read_bridge() { on "$1" timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/8080" && printf "GET /nonce HTTP/1.0\r\n\r\n" >&3 && cat <&3' _ "$bridge_a" 2>/dev/null; }
# The capture does see a nonce sent in clear: without this, the row proves nothing.
capture_start control
grep -qF "$(nonce_of a)" <<<"$(read_bridge 0)" || fail "row 2: host A cannot read A's nonce over its own bridge"
capture_stop
asroot 0 grep -aqF "$(nonce_of a)" "$W/cap/control.pcap" || fail "row 2: the capture does not see clear traffic"
# Two machines: A's container address leads to no such content from the other one.
! grep -qF "$(nonce_of a)" <<<"$(read_bridge 1 || true)" || fail "row 2: host B reaches A's container without the tunnel"
! grep -qF "$(nonce_of a)" <<<"$(in_container b wget -q -T 3 -O - "http://$bridge_a:8080/nonce" 2>/dev/null || true)" ||
  fail "row 2: B reaches A's container without the tunnel"

join a tenant
join b tenant
join o other
wait_until 240 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 2: A never read B's nonce"
wait_until 90 3 "B to fetch A's nonce" fetches b a || dump_and_fail "row 2: B never read A's nonce"
capture_start overlay
{ fetches a b && fetches b a; } || dump_and_fail "row 2: the exchange stopped under the capture"
capture_stop
for w in a b; do
  ! asroot 0 grep -aqF "$(nonce_of "$w")" "$W/cap/overlay.pcap" || fail "row 2: $w's nonce crossed host A in clear"
done
[[ -n "$(asroot 0 tcpdump -r "$W/cap/overlay.pcap" -n "udp portrange $mesh_first-$mesh_last" 2>/dev/null | head -1)" ]] ||
  fail "row 2: no WireGuard datagram in the capture"
log "row 2  K8: two machines, content both ways, never in clear, no Control Plane: PASS"

# --- row 3 (C2, C8) --------------------------------------------------------------
for from in n o; do
  for to in a b; do
    cut_off "$from" "$to" || fail "row 3: $from reads $to's nonce"
  done
done
is interfaces n 0 || fail "row 3: a workload in no network has an interface"
is peers o 0 || fail "row 3: the other tenant's network has a peer"
is peers a 1 || fail "row 3: A has a peer besides B"
log "row 3  no network and another tenant get nothing: PASS"
if [[ "$rows" == k8 ]]; then
  log "--rows k8: rows 4 to 12 not run. PASSED"
  exit 0
fi

# --- row 4 (C11) -----------------------------------------------------------------
keys_before="$(netns b wg show all peers)"
stop 1 agent
start_agent 1 true
wait_until 120 3 "A to fetch B's nonce again" fetches a b || dump_and_fail "row 4: no traffic after the restart"
is interfaces b 1 || fail "row 4: B does not have exactly one mesh interface"
[[ "$(netns b wg show all peers)" == "$keys_before" ]] || fail "row 4: B's peers changed"
log "row 4  a restarted Agent reconciles to the same tunnel: PASS"

# --- row 5 (C7) ------------------------------------------------------------------
# What host B receives from the tunnel: the only path between the two.
cut() {
  asroot 1 iptables "$1" INPUT -p udp --dport "$mesh_first:$mesh_last" \
    -m comment --comment openinfra-two-host -j DROP
}
cut -I
wait_until "$UNREACHABLE_BOUND" 5 "A to report B unreachable" shows 0 b unreachable ||
  dump_and_fail "row 5: B is not reported unreachable within ${UNREACHABLE_BOUND}s"
! shows 0 b connected || fail "row 5: B is still reported connected"
cut_off a b || fail "row 5: A reads B's nonce with the tunnel cut"
cut_off b a || fail "row 5: B reads A's nonce with the tunnel cut"
cut -D
wait_until 240 5 "A to report B connected again" shows 0 b connected || dump_and_fail "row 5: B never came back"
log "row 5  a cut path is reported unreachable, never connected: PASS"

# --- row 6 (C3, C5: the removed machine) -----------------------------------------
stop 1 agent
stopped_at=$SECONDS
is peers b 1 || fail "row 6: B lost its peer before it left"
leave b
wait_until "$REVOKE_BOUND" 1 "A to drop B" is peers a 0 || dump_and_fail "row 6: A keeps B after ${REVOKE_BOUND}s"
cut_off a b || fail "row 6: A still reads B's nonce"
cut_off b a || fail "row 6: the removed machine still reads A's nonce"
remaining=$((SILENT_HELPER_BOUND - (SECONDS - stopped_at)))
wait_until "$((remaining > 0 ? remaining : 1))" 3 "B's interface to go" is interfaces b 0 ||
  dump_and_fail "row 6: the helper left a stopped Agent's interface"
log "row 6  a removed machine is cut off, its stopped Agent's interface removed: PASS"

# --- row 7 (C3, C5: a live Agent) ------------------------------------------------
start_agent 1 true
join b tenant
wait_until 240 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 7: B did not rejoin"
leave b
wait_until "$REVOKE_BOUND" 1 "A to drop B" is peers a 0 || dump_and_fail "row 7: A keeps B after ${REVOKE_BOUND}s"
cut_off a b || fail "row 7: A still reads B's nonce"
wait_until "$REVOKE_BOUND" 1 "B's interface to go" is interfaces b 0 || dump_and_fail "row 7: B keeps its interface"
log "row 7  a member that leaves is cut off within the bound: PASS"

# --- row 9 (C13) -----------------------------------------------------------------
join b tenant
wait_until 240 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 9: B did not rejoin"
stop 0 agent
start_agent 0 false
wait_until "$REVOKE_BOUND" 1 "A's interface to go" is interfaces a 0 ||
  dump_and_fail "row 9: the mesh is off and A keeps its interface"
cut_off a b || fail "row 9: traffic still passes with the mesh off"
cut_off b a || fail "row 9: B still reads A's nonce with A's mesh off"
log "row 9  mesh off leaves no interface and no traffic: PASS"

# --- row 12 (C10), last: the chain stops -----------------------------------------
stop 0 agent
start_agent 0 true
wait_until 240 3 "A to fetch B's nonce" fetches a b || dump_and_fail "row 12: no traffic with the mesh back on"
stop 0 node
no_peers() { is peers a 0 && is peers b 0; }
wait_until "$STALE_BOUND" 3 "every peer to be dropped" no_peers ||
  dump_and_fail "row 12: peers remain ${STALE_BOUND}s after the chain stopped"
cut_off a b || fail "row 12: A still reads B's nonce"
cut_off b a || fail "row 12: B still reads A's nonce"
log "row 12 the chain stopped, every peer is dropped: PASS"
log "rows 1-7, 9 and 12 PASSED (8, 10 and 11 stay in tests/e2e/suites/99-mesh.sh)"
