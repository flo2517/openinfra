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

if (( failures > 0 )); then echo "$failures case(s) failed"; exit 1; fi
echo "all cases pass"
