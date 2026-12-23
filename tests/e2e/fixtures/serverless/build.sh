#!/usr/bin/env bash
# Rebuild the function image fixture (ADR-077) from fn-main.go, byte for byte.
# Writes blobs/sha256_<hex> (manifest, config, layer) and prints the manifest digest.
# With --check, rebuilds into a temp dir and fails if the committed blobs differ.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
pinned_go="go1.24.7"
epoch="1970-01-01T00:00:00Z"

if [[ "$(go env GOVERSION)" != "$pinned_go" ]]; then
  echo "build.sh: needs $pinned_go (found $(go env GOVERSION)); the blobs are only reproducible with the pinned toolchain" >&2
  exit 1
fi

mode="write"
[[ "${1:-}" == "--check" ]] && mode="check"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="$work/blobs"
mkdir -p "$out" "$work/root"

# 1. The static binary: no build id, no VCS stamp, fixed paths.
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" \
  -o "$work/root/fn" "$here/fn-main.go"
touch -d "@0" "$work/root/fn"
chmod 0755 "$work/root/fn"

# 2. The layer: a tar with sorted names, root owner, zero mtimes, gzip without name or time.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@0" \
  -C "$work/root" -cf "$work/layer.tar" fn
diff_id="$(sha256sum "$work/layer.tar" | cut -d' ' -f1)"
gzip -n -9 -c "$work/layer.tar" > "$work/layer.tgz"
layer_hex="$(sha256sum "$work/layer.tgz" | cut -d' ' -f1)"
layer_size="$(stat -c %s "$work/layer.tgz")"

# 3. The config, written without a trailing newline so its bytes are fixed.
printf '%s' "{\"created\":\"$epoch\",\"architecture\":\"amd64\",\"os\":\"linux\",\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[\"sha256:$diff_id\"]},\"history\":[{\"created\":\"$epoch\",\"comment\":\"Imported from -\"}],\"config\":{\"Entrypoint\":[\"/fn\"]}}" > "$work/config.json"
config_hex="$(sha256sum "$work/config.json" | cut -d' ' -f1)"
config_size="$(stat -c %s "$work/config.json")"

# 4. The canonical manifest (the Agent accepts only this serialization).
printf '%s' "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"config\":{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\"size\":$config_size,\"digest\":\"sha256:$config_hex\"},\"layers\":[{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\",\"size\":$layer_size,\"digest\":\"sha256:$layer_hex\"}]}" > "$work/manifest.json"
manifest_hex="$(sha256sum "$work/manifest.json" | cut -d' ' -f1)"

cp "$work/manifest.json" "$out/sha256_$manifest_hex"
cp "$work/config.json" "$out/sha256_$config_hex"
cp "$work/layer.tgz" "$out/sha256_$layer_hex"

if [[ "$mode" == "check" ]]; then
  if diff -r "$out" "$here/blobs" >/dev/null 2>&1; then
    echo "build.sh --check: committed blobs match a rebuild (manifest sha256:$manifest_hex)"
  else
    echo "build.sh --check: committed blobs differ from a rebuild; run build.sh to regenerate" >&2
    exit 1
  fi
else
  rm -rf "$here/blobs"
  mkdir -p "$here/blobs"
  cp "$out"/sha256_* "$here/blobs/"
  echo "sha256:$manifest_hex"
fi
