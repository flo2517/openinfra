#!/usr/bin/env bash
# Non-Docker test for the suite 90/91 result readers (lib/k67_results.sh).
# Run: bash tests/e2e/lib/test_k67_results.sh   (exit 0 = all cases pass)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/e2e/lib/k67_results.sh
. "$here/k67_results.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failures=0
expect() { # expect <description> <expected 0|1> <command...>
  local desc="$1" want="$2"; shift 2
  local got=0
  "$@" >/dev/null 2>&1 || got=$?
  if [[ "$got" -eq "$want" ]]; then echo "ok   $desc"; else echo "FAIL $desc (exit $got, want $want)"; failures=$((failures+1)); fi
}

# 1. missing file: incomplete, and no value is invented
missing="$tmp/absent.env"
expect "missing file is incomplete" 1 k67_complete "$missing"
[[ -z "$(k67_fact "$missing" K6_STATUS)" ]] && echo "ok   missing file yields no K6 value" || { echo "FAIL missing file yields a value"; failures=$((failures+1)); }

# 2. empty file: incomplete
: >"$tmp/empty.env"
expect "empty file is incomplete" 1 k67_complete "$tmp/empty.env"

# 3. partial file (no K7): incomplete
printf 'SUITE70_STATUS=pass\nK6_STATUS=pass\nK6_NOTE=a\n' >"$tmp/partial.env"
expect "file without K7 is incomplete" 1 k67_complete "$tmp/partial.env"

# 4. complete file: complete, and values read back, '=' kept in a note
printf 'SUITE70_STATUS=pass\nK6_STATUS=fail\nK6_NOTE=x = y\nK7_STATUS=pass\nK7_NOTE=ok\n' >"$tmp/full.env"
expect "complete file is complete" 0 k67_complete "$tmp/full.env"
if [[ "$(k67_fact "$tmp/full.env" K6_NOTE)" == "x = y" && "$(k67_fact "$tmp/full.env" K6_STATUS)" == "fail" ]]; then
  echo "ok   values read back, '=' kept"
else
  echo "FAIL values read back"; failures=$((failures+1))
fi

# 5. a later line wins (the hook may append)
printf 'K7_STATUS=fail\nK7_STATUS=pass\n' >"$tmp/twice.env"
[[ "$(k67_fact "$tmp/twice.env" K7_STATUS)" == "pass" ]] && echo "ok   last value wins" || { echo "FAIL last value wins"; failures=$((failures+1)); }

same() { # same <description> <got> <want>
  if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1 (got '$2', want '$3')"; failures=$((failures+1)); fi
}

# 6. only "pass" passes: a row that was not exercised is reported like a failure
same "every row passed" "$(k67_not_passed K6=pass K7=pass)" ""
same "a row not exercised is not passed" "$(k67_not_passed K5=pass "K6=non disponible" K7=fail K9= | tr '\n' ' ')" "K6 K7 K9 "

# 7. what a usage summary costs; a missing figure is not a zero
printf '{\n  "cpu_core_seconds": 2,\n  "ram_mb_seconds": 40,\n  "storage_gb_seconds": 9\n}\n' >"$tmp/usage.json"
same "CPU and memory are charged" "$(summary_charge "$tmp/usage.json")" "42"
printf '{\n  "cpu_core_seconds": 0,\n  "ram_mb_seconds": 0\n}\n' >"$tmp/zero.json"
same "zero usage costs zero" "$(summary_charge "$tmp/zero.json")" "0"
printf '{\n  "cpu_core_seconds": 2\n}\n' >"$tmp/half.json"
same "a missing figure gives nothing" "$(summary_charge "$tmp/half.json")" ""
same "a missing summary gives nothing" "$(summary_charge "$tmp/absent.json")" ""

if (( failures > 0 )); then echo "$failures case(s) failed"; exit 1; fi
echo "all cases pass"
