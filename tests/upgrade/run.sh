#!/usr/bin/env bash
# Rehearses runtime upgrades on a private chain that has lived. See README.md.
#   run.sh start <version>          a new chain on out/node-<version>, filled at that version (about 12 minutes)
#   run.sh upgrade <version>...     each one voted, applied, checked, then used
#   run.sh swap <0-3> <node>        that validator restarts on another node binary
#   run.sh fresh <node>             a node that starts from nothing must end on the same chain
#   run.sh readers <version>        the project's own readers against the chain
#   run.sh stop
# WORK: the chain's directory (out/chain). RPC: the first of its ports (19950). FROM: the running version, when an
# upgrade skips some.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/out"
export WORK="${WORK:-$out/chain}" RPC="${RPC:-19950}"

js() { (cd "$here/js" && node "$@" 2> >(grep -v 'REGISTRY\|API/INIT' >&2)); }

[ -d "$here/js/node_modules" ] || (cd "$here/js" && npm ci --silent)
command=${1:-}
shift || true
case "$command" in
start)
  # An interrupted start goes on where it was.
  if [ ! -e "$WORK/state.json" ]; then
    [ ! -e "$WORK" ] || { echo "$WORK already exists" >&2; exit 1; }
    bash "$here/net.sh" start "$out/node-$1"
    sleep 12
  fi
  js fill.mjs
  ;;
upgrade)
  for version in "$@"; do
    js upgrade.mjs "$out/wasm/$version.wasm" "$out/tools/${FROM:-$((version - 1))}"
    js live.mjs
  done
  ;;
swap) bash "$here/net.sh" swap "$1" "$2" ;;
fresh)
  bash "$here/net.sh" fresh "$1"
  js fresh.mjs
  ;;
readers) js readers.mjs "$out/tools/$1" ;;
stop) bash "$here/net.sh" stop ;;
*)
  sed -n '3,8p' "$0" >&2
  exit 1
  ;;
esac
