#!/bin/bash
set -euo pipefail

umask 077

# Every value below is written into config.yaml between double quotes or as a bare scalar,
# so a quote, a line break or a space in one of them would add keys to the config. Each is
# checked against a strict character set first, and refused before anything is written.
require_match() { # require_match <variable name> <value> <extended regex>
  local name="$1" value="$2" pattern="$3"
  if ! [[ "$value" =~ $pattern ]]; then
    echo "entrypoint: $name has a character outside its allowed set (letters, digits and a few of . _ : / , - [ ])" >&2
    exit 1
  fi
}
path_re='^/[A-Za-z0-9._/-]+$'
endpoint_re='^[][A-Za-z0-9._:/,@-]+$'
integer_re='^[0-9]+$'
decimal_re='^[0-9]+(\.[0-9]+)?$'

state_dir=${OPENINFRA_AGENT_STATE_DIR:-/var/lib/openinfra-agent}
require_match OPENINFRA_AGENT_STATE_DIR "$state_dir" "$path_re"
[[ "$state_dir" != *..* ]] || { echo "entrypoint: OPENINFRA_AGENT_STATE_DIR must not contain .." >&2; exit 1; }
advertised_endpoint=${OPENINFRA_AGENT_ADVERTISED_ENDPOINT:-https://provider-agent:50052}
control_plane_endpoint=${OPENINFRA_CONTROL_PLANE_ENDPOINT:-https://control-plane:50051}
max_workloads=${OPENINFRA_AGENT_MAX_WORKLOADS:-8}
max_cpu_cores=${OPENINFRA_AGENT_MAX_CPU_CORES:-8.0}
max_memory_mb=${OPENINFRA_AGENT_MAX_MEMORY_MB:-16384}
pids_limit=${OPENINFRA_AGENT_PIDS_LIMIT:-128}
max_egress_mbps=${OPENINFRA_AGENT_MAX_EGRESS_MBPS:-10000}
require_match OPENINFRA_AGENT_ADVERTISED_ENDPOINT "$advertised_endpoint" "$endpoint_re"
require_match OPENINFRA_CONTROL_PLANE_ENDPOINT "$control_plane_endpoint" "$endpoint_re"
require_match OPENINFRA_AGENT_MAX_WORKLOADS "$max_workloads" "$integer_re"
require_match OPENINFRA_AGENT_MAX_CPU_CORES "$max_cpu_cores" "$decimal_re"
require_match OPENINFRA_AGENT_MAX_MEMORY_MB "$max_memory_mb" "$integer_re"
require_match OPENINFRA_AGENT_PIDS_LIMIT "$pids_limit" "$integer_re"
require_match OPENINFRA_AGENT_MAX_EGRESS_MBPS "$max_egress_mbps" "$integer_re"
config_file="$state_dir/config.yaml"
identity_file="$state_dir/identity.key"
mkdir -p "$state_dir/.openinfra-state"

if [[ ! -s "$identity_file" ]]; then
  temporary_key="$identity_file.tmp"
  head -c 32 /dev/urandom > "$temporary_key"
  chmod 600 "$temporary_key"
  mv "$temporary_key" "$identity_file"
fi

if [[ ! -s "$config_file" ]]; then
  temporary_config="$config_file.tmp"
  cat > "$temporary_config" <<EOF
agent:
  id: null
  protocol_version: "1"
  agent_version: "0.1.0"
  listen_address: "0.0.0.0:50052"
  advertised_endpoint: "$advertised_endpoint"
security:
  key_path: "$identity_file"
control_plane:
  endpoint: "$control_plane_endpoint"
executor:
  state_path: "$state_dir/.openinfra-state"
  max_workloads: $max_workloads
  max_cpu_cores: $max_cpu_cores
  max_memory_mb: $max_memory_mb
  pids_limit: $pids_limit
  max_egress_mbps: $max_egress_mbps
EOF
  # ADR-044 Amendment 2: a provider is paid only through the Agent's own statements,
  # which run in chain_mode verify or pull and need a chain spec file, so the default
  # is pull and it needs OPENINFRA_AGENT_CHAIN_SPEC_PATH (a mounted chain spec file).
  # OPENINFRA_AGENT_CHAIN_MODE=verify picks verify. OPENINFRA_AGENT_CHAIN_MODE=off is the
  # rollback: the provider is not paid. A join reads the Agent's own chain in every mode
  #, so an off Agent still needs OPENINFRA_AGENT_CHAIN_SPEC_PATH to join: with the
  # spec it writes chain_mode off and joins, without it the join cannot read a chain.
  # make dev-up exports the spec before the Agent's first config is written.
  chain_spec_path=${OPENINFRA_AGENT_CHAIN_SPEC_PATH:-}
  chain_mode=${OPENINFRA_AGENT_CHAIN_MODE:-}
  case "$chain_mode" in ""|off|verify|pull) ;; *) echo "entrypoint: OPENINFRA_AGENT_CHAIN_MODE must be off, verify or pull, got '$chain_mode'" >&2; exit 1 ;; esac
  if [[ "$chain_mode" == "off" && -z "$chain_spec_path" ]]; then
    echo "entrypoint: WARNING: chain_mode off was asked for, so this provider will not be paid: the Agent signs no usage statement, collects no held charge and closes no escrow. Without OPENINFRA_AGENT_CHAIN_SPEC_PATH it also cannot join, because a join reads the Agent's own chain (ADR-044 Amendment 2)." >&2
  elif [[ -n "$chain_spec_path" ]]; then
    require_match OPENINFRA_AGENT_CHAIN_SPEC_PATH "$chain_spec_path" "$path_re"
    [[ "$chain_spec_path" != *..* ]] || { echo "entrypoint: OPENINFRA_AGENT_CHAIN_SPEC_PATH must not contain .." >&2; exit 1; }
    [[ -f "$chain_spec_path" ]] || { echo "entrypoint: OPENINFRA_AGENT_CHAIN_SPEC_PATH $chain_spec_path does not exist" >&2; exit 1; }
    cat >> "$temporary_config" <<EOF
chain:
  chain_mode: ${chain_mode:-pull}
  source: light_client
  chain_spec_path: "$chain_spec_path"
EOF
    if [[ "$chain_mode" == "off" ]]; then
      echo "entrypoint: WARNING: chain_mode off was asked for, so this provider will not be paid: the Agent signs no usage statement, collects no held charge and closes no escrow. Its join reads its own chain from the spec; the offer and the workloads wait for chain_mode pull (ADR-044 Amendment 2)." >&2
    fi
  elif [[ -n "$chain_mode" ]]; then
    echo "entrypoint: OPENINFRA_AGENT_CHAIN_MODE=$chain_mode needs OPENINFRA_AGENT_CHAIN_SPEC_PATH (the chain spec file)" >&2
    exit 1
  else
    echo "entrypoint: the default chain mode is pull and it needs OPENINFRA_AGENT_CHAIN_SPEC_PATH (a mounted chain spec file, see deployments/scripts/export-agent-chain-spec.sh). To start without one, set OPENINFRA_AGENT_CHAIN_MODE=off explicitly: a provider in off is not paid." >&2
    rm -f "$temporary_config"
    exit 1
  fi
  chmod 600 "$temporary_config"
  mv "$temporary_config" "$config_file"
fi

# The self-test (entrypoint-selftest.sh) stops here: it checks the config, nothing else.
if [[ "${OPENINFRA_ENTRYPOINT_CONFIG_ONLY:-}" == "1" ]]; then
  exit 0
fi

cd "$state_dir"
if grep -Eq '^  id: (null|~)$' "$config_file"; then
  /usr/local/bin/openinfra-agent join
fi

exec /usr/local/bin/openinfra-agent start
