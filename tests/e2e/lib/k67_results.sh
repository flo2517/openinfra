#!/usr/bin/env bash
# Readers for the KEY=VALUE result file that suite 91 writes and suite 90 reads
# (issue #338). Sourced, never executed. Every reader is total: a missing or
# partial file yields an empty value, never an error, so the caller decides.
#
# k67_fact <file> <KEY>   -- the last value of KEY, or nothing.
# k67_complete <file>     -- succeeds only when SUITE70_STATUS, K6_STATUS and
#                            K7_STATUS are all present. A missing file is incomplete.

k67_fact() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  sed -n "s/^${key}=//p" "$file" 2>/dev/null | tail -n 1 || true
}

k67_complete() {
  local file="$1" key
  [[ -f "$file" ]] || return 1
  for key in SUITE70_STATUS K6_STATUS K7_STATUS; do
    [[ -n "$(k67_fact "$file" "$key")" ]] || return 1
  done
  return 0
}
