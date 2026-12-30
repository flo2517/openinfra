#!/usr/bin/env bash
# Self-test of entrypoint.sh's config generation (ADR-044 Amendment 2): the chain section
# from OPENINFRA_AGENT_CHAIN_SPEC_PATH / OPENINFRA_AGENT_CHAIN_MODE, and the refusal of any
# value that could add keys to config.yaml (a quote, a line break, a space, `..`).
# It runs the real entrypoint with OPENINFRA_ENTRYPOINT_CONFIG_ONLY=1, which exits after the
# config is written. Usage: provider-agent/docker/entrypoint-selftest.sh
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
entrypoint="$here/entrypoint.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
spec="$work/spec.json"
printf '{"name":"x"}\n' >"$spec"
failures=0

# run_case <name> <expected rc> <env assignments...>
run_case() {
  local name="$1" want="$2"; shift 2
  rm -rf "$work/state"
  env -i PATH="$PATH" OPENINFRA_ENTRYPOINT_CONFIG_ONLY=1 OPENINFRA_AGENT_STATE_DIR="$work/state" "$@" \
    bash "$entrypoint" >"$work/out" 2>&1
  local rc=$?
  if [[ "$rc" -ne "$want" ]]; then
    echo "FAIL: $name (rc $rc, want $want)"; cat "$work/out"; failures=$((failures + 1)); return 1
  fi
  echo "ok: $name"
}
expect_line() { # expect_line <name> <fixed line>
  if ! grep -qxF -- "$2" "$work/state/config.yaml"; then
    echo "FAIL: $1 (config.yaml lacks: $2)"; failures=$((failures + 1))
  fi
}
expect_no_chain() {
  if grep -q '^chain:' "$work/state/config.yaml"; then echo "FAIL: $1 (a chain section was written)"; failures=$((failures + 1)); fi
}
expect_no_file() {
  if [[ -e "$work/state/config.yaml" ]]; then echo "FAIL: $1 (a config was written for a refused value)"; failures=$((failures + 1)); fi
}

run_case "no variable: refused, pull needs a chain spec" 1 && expect_no_file "no variable"
grep -q "OPENINFRA_AGENT_CHAIN_MODE=off" "$work/out" || { echo "FAIL: the refusal does not name the explicit off"; failures=$((failures + 1)); }
run_case "explicit off: no chain section" 0 OPENINFRA_AGENT_CHAIN_MODE=off && expect_no_chain "explicit off"
grep -q "will not be paid" "$work/out" || { echo "FAIL: explicit off prints no unpaid warning"; failures=$((failures + 1)); }
run_case "off with a spec: chain section in off, so the join can read the chain" 0 OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_CHAIN_SPEC_PATH="$spec" && {
  expect_line "off with spec" "  chain_mode: off"
  expect_line "off with spec" "  chain_spec_path: \"$spec\""
}
grep -q "will not be paid" "$work/out" || { echo "FAIL: off with a spec prints no unpaid warning"; failures=$((failures + 1)); }
run_case "off with a missing spec file is refused" 1 OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_CHAIN_SPEC_PATH="$work/absent.json"
run_case "spec only: pull" 0 OPENINFRA_AGENT_CHAIN_SPEC_PATH="$spec" && {
  expect_line "spec only" "  chain_mode: pull"
  expect_line "spec only" "  chain_spec_path: \"$spec\""
}
run_case "spec and verify" 0 OPENINFRA_AGENT_CHAIN_SPEC_PATH="$spec" OPENINFRA_AGENT_CHAIN_MODE=verify \
  && expect_line "spec and verify" "  chain_mode: verify"
run_case "a mode without a spec is refused" 1 OPENINFRA_AGENT_CHAIN_MODE=pull
run_case "an unknown mode is refused" 1 OPENINFRA_AGENT_CHAIN_MODE=banana
run_case "a missing spec file is refused" 1 OPENINFRA_AGENT_CHAIN_SPEC_PATH="$work/absent.json"

# These cases name `off` so the missing chain spec is never what refuses them.
# Values that would add keys or break the YAML are refused before any config is written.
nl=$'\n'
# The files really exist, so only the character check can refuse them, not the file test.
quote_file="$work/spec\".json"
newline_file="$work/spec${nl}chain_mode: off.json"
space_file="$work/spec file.json"
for f in "$quote_file" "$newline_file" "$space_file"; do printf '{"name":"x"}\n' >"$f"; done
bad_paths=(
  "$quote_file"
  "$newline_file"
  "$space_file"
  "$work/../$(basename "$work")/spec.json"
  "relative.json"
)
for bad in "${bad_paths[@]}"; do
  run_case "chain spec path refused: $(printf '%q' "$bad")" 1 OPENINFRA_AGENT_CHAIN_SPEC_PATH="$bad" && expect_no_file "chain spec path"
done
run_case "endpoint with a quote and a line break refused" 1 \
  OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_ADVERTISED_ENDPOINT="https://a:1\"${nl}evil: true" && expect_no_file "advertised endpoint"
run_case "control plane endpoint with a space refused" 1 \
  OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_CONTROL_PLANE_ENDPOINT="https://a:1 b" && expect_no_file "control plane endpoint"
run_case "a non-number worker limit refused" 1 OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_MAX_WORKLOADS="8${nl}evil: true" && expect_no_file "max workloads"
run_case "a non-number cpu limit refused" 1 OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_MAX_CPU_CORES="8.0\"" && expect_no_file "max cpu"
run_case "a state dir with .. refused" 1 OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_STATE_DIR="$work/state/../x"
run_case "ordinary endpoints and limits accepted" 0 \
  OPENINFRA_AGENT_CHAIN_MODE=off OPENINFRA_AGENT_ADVERTISED_ENDPOINT="https://provider.example.org:50052" \
  OPENINFRA_CONTROL_PLANE_ENDPOINT="https://cp-1:50051,https://[::1]:50051" \
  OPENINFRA_AGENT_MAX_CPU_CORES=4.5 OPENINFRA_AGENT_MAX_WORKLOADS=3

if [[ "$failures" -ne 0 ]]; then echo "entrypoint-selftest: $failures failure(s)"; exit 1; fi
echo "entrypoint-selftest: all checks passed"
