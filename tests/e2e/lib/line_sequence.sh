#!/usr/bin/env bash
# Checks the numbered lines a logs read prints. The writer container prints "line N" with a rising N, one line
# every half second, and the reader prints each record as "<sequence><TAB><payload>". Sourced, never executed.

# line_numbers <file>: the N of each "line N" payload in a read's output, in the order printed.
line_numbers() {
  grep -o 'line [0-9][0-9]*$' "$1" | awk '{ print $2 }'
}

# check_sequence <file> <min-count>: the numbers start at 1, the writer's first line, and are consecutive, in order,
# with none missing and none twice.
# Prints the reason and returns 1 otherwise.
check_sequence() {
  local file="$1" min="$2" i=0 first=0 n
  local -a nums
  mapfile -t nums < <(line_numbers "$file")
  if (( ${#nums[@]} < min )); then
    echo "$file: ${#nums[@]} line(s), want at least $min"; return 1
  fi
  first="${nums[0]}"
  if (( first != 1 )); then
    echo "$file: the first line read is $first, want 1: the start of the log is lost"; return 1
  fi
  for n in "${nums[@]}"; do
    if (( n != first + i )); then
      echo "$file: line $((first + i)) is missing or out of order (found $n at position $i)"; return 1
    fi
    i=$((i + 1))
  done
  return 0
}

# check_prefix <earlier-file> <later-file>: the later read holds every line of the earlier one, the same numbers in
# the same places, so nothing was lost between the two reads and nothing appears twice.
check_prefix() {
  local earlier="$1" later="$2" i
  local -a a b
  mapfile -t a < <(line_numbers "$earlier")
  mapfile -t b < <(line_numbers "$later")
  if (( ${#b[@]} < ${#a[@]} )); then
    echo "$later: ${#b[@]} line(s), but $earlier had ${#a[@]}: lines were lost"; return 1
  fi
  for i in "${!a[@]}"; do
    if (( a[i] != b[i] )); then
      echo "$later: position $i is ${b[i]}, but $earlier had ${a[i]}: lines were lost, moved or repeated"; return 1
    fi
  done
  return 0
}

# check_grew <earlier-file> <later-file> <min-more>: the later read holds at least <min-more> lines more. Without it a
# log that stopped moving would pass the two checks above.
check_grew() {
  local earlier="$1" later="$2" more="$3" a b
  a="$(line_numbers "$earlier" | wc -l)"
  b="$(line_numbers "$later" | wc -l)"
  if (( b < a + more )); then
    echo "$later: $b line(s), and $earlier had $a: want at least $more more"; return 1
  fi
  return 0
}

# record_sequences <file>: the sequence of each record a read printed ("<sequence><TAB><payload>"), in the order printed.
record_sequences() {
  awk -F'\t' 'NF > 1 && $1 ~ /^[0-9]+$/ { print $1 }' "$1"
}

# check_gap_placement <before-file> <after-file>: the one gap a killed Agent declares sits exactly at the stop. The reader
# prints a batch's records first and its gaps after them, and an unknown gap after every batch, so a gap's place in the
# output says nothing: this compares sequences only, never the order of the printed lines.
#   - the read after the restart declares exactly one gap;
#   - the gap starts right after the last sequence read before the stop;
#   - it ends where a reserved block ends (the Agent reserves 256 numbers at a time, log_session.rs RESERVE_BLOCK), and
#     no record carries a number inside it;
#   - the next number, the first of the next block, is a record.
# Prints the reason and returns 1 when the placement is wrong, 2 when only that next record is not there yet: the read
# may have come before the restarted Agent's first batch, so the caller can read again.
check_gap_placement() {
  local before="$1" after="$2" gaps gap_from gap_to last_before inside
  gaps="$(grep -c '^declared gap' "$after")"
  if [[ "$gaps" != 1 ]]; then
    echo "$after: ${gaps:-0} declared gap(s), want exactly 1"; return 1
  fi
  read -r gap_from gap_to < <(sed -nE 's/^declared gap: sequences ([0-9]+) through ([0-9]+).*/\1 \2/p' "$after")
  if [[ -z "$gap_from" || -z "$gap_to" ]]; then
    echo "$after: the declared gap names no range"; return 1
  fi
  last_before="$(record_sequences "$before" | sort -n | tail -n 1)"
  if [[ "$last_before" != "$((gap_from - 1))" ]]; then
    echo "the last sequence read before the stop is ${last_before:-none}, but the gap is $gap_from through $gap_to"; return 1
  fi
  if (( gap_to < gap_from || (gap_to + 1) % 256 != 0 )); then
    echo "the gap is $gap_from through $gap_to: it does not end where a reserved block of 256 ends"; return 1
  fi
  inside="$(record_sequences "$after" | awk -v a="$gap_from" -v b="$gap_to" '$1 >= a + 0 && $1 <= b + 0 { print $1; exit }')"
  if [[ -n "$inside" ]]; then
    echo "$after: sequence $inside is a record, but the gap is $gap_from through $gap_to"; return 1
  fi
  if ! record_sequences "$after" | awk -v want="$((gap_to + 1))" '$1 == want + 0 { found = 1 } END { exit !found }'; then
    echo "$after: sequence $((gap_to + 1)), the first after the gap $gap_from through $gap_to, is not read"; return 2
  fi
  return 0
}

# print_gap_context <file>: for a failed row, the whole read, then each declared gap with the 3 records printed on each
# side of it, the lowest and highest sequence, and the first sequence above the gap.
print_gap_context() {
  local file="$1" gap_to
  [[ -e "$file" ]] || { echo "$file: this read was never made"; return 0; }
  echo "--- $file, whole"
  cat "$file"
  echo "--- $file, around the declared gap"
  grep -B 3 -A 3 '^declared gap' "$file" || echo "no declared gap"
  gap_to="$(sed -nE 's/^declared gap: sequences [0-9]+ through ([0-9]+).*/\1/p' "$file" | head -n 1)"
  record_sequences "$file" | sort -n | awk -v to="${gap_to:-}" '
    NR == 1 { low = $1 }
    { high = $1 }
    to != "" && above == "" && $1 > to + 0 { above = $1 }
    END {
      print "lowest sequence: " (NR ? low : "none") "; highest sequence: " (NR ? high : "none")
      if (to != "") print "first sequence above " to ": " (above == "" ? "none" : above)
    }'
}
