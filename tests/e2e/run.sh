#!/usr/bin/env bash
# tests/e2e/run.sh -- dispatcher for the E2E suite matrix (issue #17).
#
# Usage:
#   tests/e2e/run.sh                # run every suite in tests/e2e/suites/, in order
#   tests/e2e/run.sh 00-happy-path  # run just one suite (name, with or without .sh)
#   tests/e2e/run.sh 00-happy-path 20-chaos-injection   # run a chosen subset, in the order given
#
# Each suite is a fully independent, self-cleaning script (own fixtures,
# own cleanup trap, own timeout -- see tests/e2e/lib/common.sh and
# tests/e2e/AGENTS.md); this script's only job is to build the shared
# binaries once, run the chosen suites in sequence under a wall-clock
# timeout each, and stop at the first failure so a broken suite doesn't
# run the next one against whatever state it left behind.
#
# Requires the Compose dev stack already running (`make dev-up`) and a
# populated `.env` (`cp .env.example .env`), same as the pre-restructure
# tests/e2e/run.sh always did.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
suites_dir="$repo_root/tests/e2e/suites"

test -f "$repo_root/.env" || {
  echo "run.sh: $repo_root/.env is missing -- run 'cp .env.example .env' first" >&2
  exit 1
}

export E2E_REPO_ROOT="$repo_root"
# shellcheck source=tests/e2e/lib/common.sh
. "$repo_root/tests/e2e/lib/common.sh"
# E2E_RUN_ID is exported by common.sh so every suite subprocess below
# shares the same run-unique resource-naming suffix instead of deriving
# its own.

# Per-suite wall-clock budget. Generous on purpose (real on-chain finality
# waits, real container restarts) -- see each suite's own header comment
# for what it actually spends its time on. Override per-invocation with
# E2E_SUITE_TIMEOUT_SECONDS if a slower environment needs more room.
suite_timeout="${E2E_SUITE_TIMEOUT_SECONDS:-1800}"

declare -a requested=("$@")
declare -a suite_paths=()
if [[ ${#requested[@]} -eq 0 ]]; then
  while IFS= read -r path; do
    suite_paths+=("$path")
  done < <(find "$suites_dir" -maxdepth 1 -name '*.sh' | sort)
else
  for name in "${requested[@]}"; do
    name="${name%.sh}"
    path="$suites_dir/$name.sh"
    [[ -f "$path" ]] || { echo "run.sh: no such suite: $name (looked for $path)" >&2; exit 1; }
    suite_paths+=("$path")
  done
fi

[[ ${#suite_paths[@]} -gt 0 ]] || { echo "run.sh: no suites found in $suites_dir" >&2; exit 1; }

# Pre-build $E2E_BIN_DIR's shared binaries (agent-cli, workloadctl,
# controlplane-admin, controlplane) exactly once here, up front, only if
# at least one selected suite will actually need them (grep for the call
# each such suite makes right after sourcing common.sh, rather than
# hardcoding suite names -- correct automatically as suites are added).
# Without this, a run that mixes e.g. 00-happy-path and
# 30-migrations-rollback would otherwise build once per suite that needs
# them (each is a separate `bash` subprocess, per this file's own header
# comment); a run of only bin-free suites (30-migrations-rollback alone,
# as CI's e2e-migrations job does) now pays zero build cost at all.
if grep -q '^ensure_shared_binaries$' "${suite_paths[@]}" 2>/dev/null; then
  ensure_shared_binaries
fi

echo "== E2E run $E2E_RUN_ID: ${#suite_paths[@]} suite(s), ${suite_timeout}s each =="

overall_start=$(date +%s)
# Top up the Network Validators' accounts before every suite. Each validator is
# funded 2500 and bonds 2000 at bootstrap, so it has about 500 free for fees.
# Under a long run of suites (on-chain governance votes, the daemons' own
# submissions) that margin runs out and a later suite's verify-provider fails
# with "Inability to pay some fees" (batch 8, suite 75). fund-dev-providers.sh
# verifies that each account's finalized free balance covers the amount; its
# output is kept in the log, so the balances are visible per suite.
topup_validators() {
  local pub account
  for pub in "$repo_root"/deployments/local/validators/*-public.hex; do
    [[ -f "$pub" ]] || continue
    account="$(tr -d '[:space:]' < "$pub")"
    echo "validator top-up: $(basename "$pub" -public.hex) (account $account) before the next suite"
    # A failed top-up stops the run here. The earlier form piped the script
    # into grep with `|| true`, which hid a failed top-up until the next suite
    # failed on fees.
    local out
    if ! out="$("$repo_root/deployments/scripts/fund-dev-providers.sh" "$account:validator-topup" 2>&1)"; then
      printf '%s\n' "$out" | sed 's/^/  /' >&2
      echo "validator top-up failed for $(basename "$pub" -public.hex)" >&2
      return 1
    fi
    printf '%s\n' "$out" | grep -E "verification|funded|short|FAIL|fail" | sed 's/^/  /' || true
  done
}

# Print each Network Validator's finalized free balance, labelled. Read the way
# deployments/scripts/fund-dev-providers.sh reads it (System::Account, u64 LE at
# offset 16), so a run's log shows where a validator's money went, suite by suite.
validator_balances() {
  local label="$1" pub account
  for pub in "$repo_root"/deployments/local/validators/*-public.hex; do
    [[ -f "$pub" ]] || continue
    account="$(tr -d '[:space:]' < "$pub")"
    python3 - "${SUBSTRATE_RPC_URL:-http://127.0.0.1:9944}" "$account" "$(basename "$pub" -public.hex)" "$label" <<'PY' || true
import hashlib, json, sys, urllib.request
rpc, account, name, label = sys.argv[1:5]
key = ("0x26aa394eea5630e07c48ae0c9558cef7" "b99d880ec681799c0cf30e8886371da9"
       + hashlib.blake2b(bytes.fromhex(account), digest_size=16).hexdigest() + account)
req = urllib.request.Request(rpc, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "state_getStorage", "params": [key]}).encode(), headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        result = json.loads(r.read()).get("result")
    free = int.from_bytes(bytes.fromhex(result[2:])[16:24], "little") if result else 0
except Exception:
    free = -1
print(f"balance [{label}] {name} free={free}")
PY
  done
}

for path in "${suite_paths[@]}"; do
  validator_balances "before $(basename "$path" .sh)"
  topup_validators
  name="$(basename "$path" .sh)"
  echo
  echo "===== running suite: $name (timeout ${suite_timeout}s) ====="
  start=$(date +%s)
  # A suite still alive 5 minutes after its limit is killed: a cleanup step that
  # hangs does not hold the runner.
  if timeout --kill-after=300s "${suite_timeout}s" bash "$path"; then
    elapsed=$(( $(date +%s) - start ))
    echo "===== suite $name PASSED (${elapsed}s) ====="
    validator_balances "after $name"
  else
    status=$?
    elapsed=$(( $(date +%s) - start ))
    if [[ "$status" -eq 124 || "$status" -eq 137 ]]; then
      echo "===== suite $name TIMED OUT after ${suite_timeout}s =====" >&2
    else
      echo "===== suite $name FAILED after ${elapsed}s (exit $status) =====" >&2
    fi
    validator_balances "after $name (failed)"
    exit "$status"
  fi
done

overall_elapsed=$(( $(date +%s) - overall_start ))
echo
echo "== all ${#suite_paths[@]} suite(s) passed in ${overall_elapsed}s =="
