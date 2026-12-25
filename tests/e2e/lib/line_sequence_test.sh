#!/usr/bin/env bash
# Shell test for lib/line_sequence.sh with stub read outputs (no Docker, no stack).
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$here/line_sequence.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
stub() { # stub <name> <numbers...>: a read output with one "<seq><TAB>line N" line per number
  local name="$1" file; file="$work/$1"; shift
  : >"$file"
  local seq=0 n
  for n in "$@"; do printf '%d\tline %d\n' "$seq" "$n" >>"$file"; seq=$((seq + 1)); done
  echo "$file"
}
expect() { # expect <name> <want-rc> <command...>
  local name="$1" want="$2"; shift 2
  local out rc
  out="$("$@" 2>&1)"; rc=$?
  if [[ "$rc" != "$want" ]]; then echo "FAIL $name: rc=$rc want $want: $out"; failures=$((failures + 1))
  else echo "ok   $name"; fi
}
good=$(stub good 0 1 2 3 4)
missing=$(stub missing 0 1 3 4)
twice=$(stub twice 0 1 1 2)
reordered=$(stub reordered 0 2 1 3)
short=$(stub short 0 1)
later=$(stub later 0 1 2 3 4 5 6)
lost=$(stub lost 0 1 3 4 5)
moved=$(stub moved 0 1 2 3 9)
expect "consecutive numbers pass" 0 check_sequence "$good" 3
expect "a missing number fails" 1 check_sequence "$missing" 3
expect "a repeated number fails" 1 check_sequence "$twice" 3
expect "out of order fails" 1 check_sequence "$reordered" 3
expect "too few lines fails" 1 check_sequence "$short" 3
expect "a later read that keeps every line passes" 0 check_prefix "$good" "$later"
expect "a later read missing a line fails" 1 check_prefix "$good" "$lost"
expect "a later read with a moved line fails" 1 check_prefix "$good" "$moved"
exit "$failures"
