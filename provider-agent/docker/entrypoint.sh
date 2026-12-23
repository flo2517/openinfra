#!/bin/bash
set -euo pipefail

umask 077
state_dir=${OPENINFRA_AGENT_STATE_DIR:-/var/lib/openinfra-agent}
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
  advertised_endpoint: "${OPENINFRA_AGENT_ADVERTISED_ENDPOINT:-https://provider-agent:50052}"
security:
  key_path: "$identity_file"
control_plane:
  endpoint: "${OPENINFRA_CONTROL_PLANE_ENDPOINT:-https://control-plane:50051}"
executor:
  state_path: "$state_dir/.openinfra-state"
  max_workloads: ${OPENINFRA_AGENT_MAX_WORKLOADS:-8}
  max_cpu_cores: ${OPENINFRA_AGENT_MAX_CPU_CORES:-8.0}
  max_memory_mb: ${OPENINFRA_AGENT_MAX_MEMORY_MB:-16384}
  pids_limit: ${OPENINFRA_AGENT_PIDS_LIMIT:-128}
  max_egress_mbps: ${OPENINFRA_AGENT_MAX_EGRESS_MBPS:-10000}
EOF
  # ADR-044 Amendment 2: a provider is paid only through the Agent's own statements,
  # which run in chain_mode verify or pull and need a chain spec file. Giving the
  # path (OPENINFRA_AGENT_CHAIN_SPEC_PATH) writes a pull config; the mode can be
  # set with OPENINFRA_AGENT_CHAIN_MODE. Without a spec the config has no chain
  # section (chain_mode off), the dev stack's shape: make dev-up moves it later.
  chain_spec_path=${OPENINFRA_AGENT_CHAIN_SPEC_PATH:-}
  chain_mode=${OPENINFRA_AGENT_CHAIN_MODE:-}
  case "$chain_mode" in ""|off|verify|pull) ;; *) echo "entrypoint: OPENINFRA_AGENT_CHAIN_MODE must be off, verify or pull, got '$chain_mode'" >&2; exit 1 ;; esac
  if [[ -n "$chain_spec_path" ]]; then
    [[ -f "$chain_spec_path" ]] || { echo "entrypoint: OPENINFRA_AGENT_CHAIN_SPEC_PATH $chain_spec_path does not exist" >&2; exit 1; }
    cat >> "$temporary_config" <<EOF
chain:
  chain_mode: ${chain_mode:-pull}
  source: light_client
  chain_spec_path: "$chain_spec_path"
EOF
  elif [[ -n "$chain_mode" && "$chain_mode" != "off" ]]; then
    echo "entrypoint: OPENINFRA_AGENT_CHAIN_MODE=$chain_mode needs OPENINFRA_AGENT_CHAIN_SPEC_PATH (the chain spec file)" >&2
    exit 1
  fi
  chmod 600 "$temporary_config"
  mv "$temporary_config" "$config_file"
fi

cd "$state_dir"
if grep -Eq '^  id: (null|~)$' "$config_file"; then
  /usr/local/bin/openinfra-agent join
fi

exec /usr/local/bin/openinfra-agent start
