#!/usr/bin/env bash
# Self-test of set_agent_chain_source (tests/e2e/lib/common.sh): with no source it fails at once with
# a clear message, an unknown source fails and leaves config.yaml unchanged, and operator_node flips
# the source and the endpoint of a config.yaml shaped like `agent-cli init` writes it.
# Usage: tests/e2e/lib/chain-source-selftest.sh
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
export E2E_REPO_ROOT="$repo_root"
export SUBSTRATE_RPC_URL="http://127.0.0.1:9944"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# common.sh sets errexit when sourced; this test checks each return code itself.
set +e

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

fixture() {
  cat >"$1/config.yaml" <<'YAML'
agent:
  id: null
chain:
  chain_mode: off
  source: light_client
  operator_node_endpoint: ''
  chain_spec_path: ''
YAML
}

check() { # check <name> <condition...>
  local name="$1"; shift
  if "$@"; then echo "ok: $name"; else echo "FAIL: $name"; failures=$((failures + 1)); fi
}

# 1. No source given: refused at once, with the reason, and the config is not touched.
dir1="$work/none"; mkdir -p "$dir1"; fixture "$dir1"; cp "$dir1/config.yaml" "$dir1/before.yaml"
out1="$(set_agent_chain_source "$dir1" 2>&1)"; rc1=$?
check "no source: refused" test "$rc1" -ne 0
check "no source: names the missing source" grep -q "no chain source given" <<<"$out1"
check "no source: config unchanged" cmp -s "$dir1/config.yaml" "$dir1/before.yaml"

# 2. An unknown source: refused, config unchanged.
dir2="$work/unknown"; mkdir -p "$dir2"; fixture "$dir2"; cp "$dir2/config.yaml" "$dir2/before.yaml"
out2="$(set_agent_chain_source "$dir2" light_client 2>&1)"; rc2=$?
check "unknown source: refused" test "$rc2" -ne 0
check "unknown source: names it" grep -q "unknown chain source 'light_client'" <<<"$out2"
check "unknown source: config unchanged" cmp -s "$dir2/config.yaml" "$dir2/before.yaml"

# 3. operator_node: the source and the endpoint are set, chain_mode stays off.
dir3="$work/operator"; mkdir -p "$dir3"; fixture "$dir3"
set_agent_chain_source "$dir3" operator_node >/dev/null 2>&1; rc3=$?
check "operator_node: accepted" test "$rc3" -eq 0
check "operator_node: source flipped" grep -qx "  source: operator_node" "$dir3/config.yaml"
check "operator_node: endpoint set" grep -qxF "  operator_node_endpoint: 'http://127.0.0.1:9944'" "$dir3/config.yaml"
check "operator_node: chain_mode untouched" grep -qx "  chain_mode: off" "$dir3/config.yaml"

if [[ "$failures" -ne 0 ]]; then
  echo "chain-source-selftest: $failures failure(s)" >&2
  exit 1
fi
echo "chain-source-selftest: all checks passed"
