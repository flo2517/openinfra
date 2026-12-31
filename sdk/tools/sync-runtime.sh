#!/usr/bin/env bash
# One command that regenerates every copy of the runtime's declared version and of the call
# manifests, from the committed runtime metadata dump (sdk/metadata/runtime-metadata.hex):
#
#   make sdk-sync          (from the repository root; this script)
#
# The outputs: sdk/metadata/{runtime-version,tenant-calls,tenant-call-types,storage-layout}.json,
# sdk/typescript/src/generated/*.ts, sdk/python/tenant_sdk/runtime_version.py and
# control-plane/pkg/tenantclient/runtime_version_generated.go. Commit everything it changes.
#
# After a runtime change, refresh the dump first, which builds the runtime (slow):
#
#   make sdk-dump
#
# CI's blockchain job compares the committed outputs with this one's and names this command
# when they differ. Requires cargo (blockchain workspace), node 22 and python3.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dump="$root/sdk/metadata/runtime-metadata.hex"
if [ ! -f "$dump" ]; then
  echo "sync-runtime: $dump is missing. Run make sdk-dump first." >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

codegen() {
  (cd "$root/blockchain" && cargo run -q --locked -p tenant-codegen -- "$@")
}

codegen "$dump" > "$tmp/tenant-calls.json"
codegen --types "$dump" > "$tmp/tenant-call-types.json"
codegen --version "$dump" > "$tmp/runtime-version.json"
(cd "$root/blockchain" && cargo run -q --locked -p tenant-codegen --bin storage_layout -- "$dump" runtime/src/lib.rs) \
  > "$tmp/storage-layout.json"
mv "$tmp/tenant-calls.json" "$root/sdk/metadata/tenant-calls.json"
mv "$tmp/tenant-call-types.json" "$root/sdk/metadata/tenant-call-types.json"
mv "$tmp/runtime-version.json" "$root/sdk/metadata/runtime-version.json"
mv "$tmp/storage-layout.json" "$root/sdk/metadata/storage-layout.json"

(cd "$root/sdk/typescript" && node tools/generate-calls.mjs)
python3 "$root/sdk/python/tools/generate_runtime_version.py"

echo "sync-runtime: done. Review with git status and commit the changed files."
