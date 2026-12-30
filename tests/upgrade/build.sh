#!/usr/bin/env bash
# Builds what a rehearsal needs, into tests/upgrade/out. The checkout moves to each commit and back.
#   build.sh node <version>:<commit>       the node of the first version, out/node-<version>
#   build.sh runtimes <version>:<commit>...  out/wasm/<version>.wasm, and each version's own operator tool
#   build.sh readers <version>             the readers of the checkout as it is, which must be that version
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$here/out"
target="${CARGO_TARGET_DIR:-$repo/blockchain/target}"
agent_target="${AGENT_TARGET_DIR:-$repo/provider-agent/target}"
unset SKIP_WASM_BUILD
cd "$repo"

usage() { sed -n '2,5p' "$0" >&2; exit 1; }

# fast-governance: minutes instead of days between a vote and its execution. Never on a public network.
cargo_build() { (cd blockchain && CARGO_TARGET_DIR="$target" cargo build --features fast-governance --locked "$@"); }

checkout() {
  git checkout -q --detach "$1"
  # Cargo compares times: another commit's build can look newer than these sources.
  touch blockchain/pallets/*/src/*.rs blockchain/runtime/src/*.rs blockchain/runtime/build.rs
}

[ $# -ge 2 ] || usage
command=$1
shift
if [ "$command" != readers ]; then
  [ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "the checkout has uncommitted changes" >&2; exit 1; }
  back="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
  # This script and its helpers may not exist at the commits it visits.
  trap 'git checkout -q "$back"' EXIT
fi
case "$command" in
node)
  version=${1%:*}
  checkout "${1#*:}"
  cargo_build -p openinfra-node --release
  install -D "$target/release/openinfra-node" "$out/node-$version"
  ;;
runtimes)
  for pair in "$@"; do
    version=${pair%:*}
    checkout "${pair#*:}"
    cargo_build -p openinfra-runtime
    install -D "$target/debug/wbuild/openinfra-runtime/openinfra_runtime.wasm" "$out/wasm/$version.wasm"
    (cd control-plane && go build -o "$out/tools/$version/" ./cmd/networkvalidator)
  done
  ;;
readers)
  mkdir -p "$out/tools/$1"
  (cd control-plane && go build -o "$out/tools/$1/" ./cmd/chainread)
  (cd tests/e2e/tools/chainverify && go build -o "$out/tools/$1/" .)
  (cd provider-agent && CARGO_TARGET_DIR="$agent_target" cargo build -p agent-chain --example chain_read --locked)
  install "$agent_target/debug/examples/chain_read" "$out/tools/$1/"
  ;;
*) usage ;;
esac
