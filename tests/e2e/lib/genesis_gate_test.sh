#!/usr/bin/env bash
# Shell test for the genesis gate in lib/common.sh (no Docker, no node).
# Feeds the real abbreviated log line the Agent prints and checks the three
# outcomes: match (0), mismatch (1) and unreadable (2).
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
common="$here/common.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Only the functions under test are loaded: common.sh itself needs a stack.
eval "$(sed -n '/^log_grep()/,/^}/p; /^e2e_port()/,/^}/p; /^agent_genesis_hash()/,/^}/p; /^genesis_matches_agent()/,/^}/p' "$common")"
suite_name="genesis-gate-test"
log() { printf '[%s] %s\n' "$suite_name" "$*"; }

# The node's full block-0 hash, ending in the abbreviated suffix of the real log.
node_hash="0xe1a635c9$(printf '0%.0s' $(seq 1 48))f90f0c1c"
node_genesis_hash() { echo "$node_hash"; }

failures=0
check() { # check <name> <expected-rc> <actual-rc> <log-substring>
  local name="$1" want="$2" got="$3" needle="$4" out="$5"
  if [[ "$got" != "$want" ]] || ! grep -q -- "$needle" <<<"$out"; then
    echo "FAIL $name: rc=$got (want $want), output: $out"; failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

# 1. The real abbreviated line from batch 2 (U+2026 between the hex halves).
printf '%s\n' "INFO Chain initialization complete for openinfra-dev. Name: OpenInfra Dev. Genesis hash: 0xe1a6…0c1c." >"$work/match.log"
out="$(genesis_matches_agent "$work/match.log" 2>&1)"; rc=$?
check "abbreviated line matches" 0 "$rc" "matches the running node" "$out"

# 2. A different chain: the same shape of line, other prefix and suffix.
printf '%s\n' "INFO Chain initialization complete for openinfra-dev. Name: OpenInfra Dev. Genesis hash: 0x1e94…54e4." >"$work/mismatch.log"
out="$(genesis_matches_agent "$work/mismatch.log" 2>&1)"; rc=$?
check "other genesis is a mismatch" 1 "$rc" "GENESIS GATE: MISMATCH" "$out"

# 3. No genesis line at all: unreadable, never a pass.
printf '%s\n' "INFO some unrelated line" >"$work/none.log"
out="$(genesis_matches_agent "$work/none.log" 2>&1)"; rc=$?
check "missing hash is unreadable" 2 "$rc" "GENESIS GATE: UNREADABLE" "$out"

# 4. Full 64-hex hash printed in full also matches.
printf '%s\n' "Genesis hash: $node_hash" >"$work/full.log"
out="$(genesis_matches_agent "$work/full.log" 2>&1)"; rc=$?
check "full hash matches" 0 "$rc" "matches the running node" "$out"

if (( failures > 0 )); then echo "$failures failed"; exit 1; fi
echo "all genesis gate checks passed"
