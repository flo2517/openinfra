#!/usr/bin/env bash
# Checks the numbered lines a logs read prints. The writer container prints "line N" with a rising N, one line
# every half second, and the reader prints each record as "<sequence><TAB><payload>". Sourced, never executed.

# line_numbers <file>: the N of each "line N" payload in a read's output, in the order printed.
line_numbers() {
  grep -o 'line [0-9][0-9]*$' "$1" | awk '{ print $2 }'
}

# check_sequence <file> <min-count>: the numbers are consecutive, in order, with none missing and none twice.
# Prints the reason and returns 1 otherwise.
check_sequence() {
  local file="$1" min="$2" i=0 first=0 n
  local -a nums
  mapfile -t nums < <(line_numbers "$file")
  if (( ${#nums[@]} < min )); then
    echo "$file: ${#nums[@]} line(s), want at least $min"; return 1
  fi
  first="${nums[0]}"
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
