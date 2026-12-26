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
good=$(stub good 1 2 3 4 5)
missing=$(stub missing 1 2 4 5)
twice=$(stub twice 1 2 2 3)
reordered=$(stub reordered 1 3 2 4)
short=$(stub short 1 2)
later=$(stub later 1 2 3 4 5 6 7)
lost=$(stub lost 1 2 4 5 6)
moved=$(stub moved 1 2 3 4 9)
headless=$(stub headless 2 3 4 5)
expect "consecutive numbers pass" 0 check_sequence "$good" 3
expect "a missing number fails" 1 check_sequence "$missing" 3
expect "a repeated number fails" 1 check_sequence "$twice" 3
expect "out of order fails" 1 check_sequence "$reordered" 3
expect "too few lines fails" 1 check_sequence "$short" 3
expect "a later read that keeps every line passes" 0 check_prefix "$good" "$later"
expect "a later read missing a line fails" 1 check_prefix "$good" "$lost"
expect "a later read with a moved line fails" 1 check_prefix "$good" "$moved"
expect "a log without its first line fails" 1 check_sequence "$headless" 3
expect "a log that grew passes" 0 check_grew "$good" "$later" 2
expect "a log that did not grow fails" 1 check_grew "$good" "$good" 1

# The gap of a killed Agent. The reader prints it after the records of its batch, so the good read ends with it.
records() { # records <from> <to> <first line>: one "<seq><TAB>line N" per sequence
  local seq n="$3"
  for (( seq = $1; seq <= $2; seq++ )); do printf '%d\tline %d\n' "$seq" "$n"; n=$((n + 1)); done
}
gap_line() { echo "declared gap: sequences $1 through $2: an unknown number of lines may be missing"; }
records 0 255 1 >"$work/before"
{ records 0 255 1; records 512 767 257; gap_line 256 511; } >"$work/after"
{ records 0 255 1; gap_line 256 511; records 512 767 257; } >"$work/after-in-order"
grep -v '^512	' "$work/after" >"$work/no-first"
sed 's/256 through 511/256 through 300/' "$work/after" >"$work/short-gap"
sed 's/256 through 511/200 through 511/' "$work/after" >"$work/early-gap"
{ cat "$work/after"; gap_line 768 1023; } >"$work/two-gaps"
{ cat "$work/after"; printf '400\tline 9\n'; } >"$work/inside"
{ records 0 255 1; records 512 767 257; } >"$work/no-gap"
expect "a gap printed after every record passes" 0 check_gap_placement "$work/before" "$work/after"
expect "a gap printed in its place passes" 0 check_gap_placement "$work/before" "$work/after-in-order"
expect "the first record after the gap not read yet asks for another read" 2 check_gap_placement "$work/before" "$work/no-first"
expect "a gap that ends inside a block fails" 1 check_gap_placement "$work/before" "$work/short-gap"
expect "a gap that does not start at the stop fails" 1 check_gap_placement "$work/before" "$work/early-gap"
expect "two gaps fail" 1 check_gap_placement "$work/before" "$work/two-gaps"
expect "a record inside the gap fails" 1 check_gap_placement "$work/before" "$work/inside"
expect "no gap fails" 1 check_gap_placement "$work/before" "$work/no-gap"
exit "$failures"
