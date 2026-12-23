#!/usr/bin/env bash
# Writes the dependency skeleton of the blockchain workspace: every Cargo.toml,
# Cargo.lock and build.rs, plus an empty stub for each target of each crate.
# The image's deps stage builds the dependencies against these stubs, so the
# result does not change when only the workspace's Rust sources change.
#
# Usage: make-deps-skeleton.sh <source root> <output dir>
#
# The stubs are listed in <output dir>/.deps-stubs (paths relative to the
# output dir). The final stage deletes them before it copies the real sources.
set -euo pipefail

src=${1:?usage: make-deps-skeleton.sh <source root> <output dir>}
out=${2:?usage: make-deps-skeleton.sh <source root> <output dir>}

mkdir -p "$out"
cp "$src/Cargo.toml" "$src/Cargo.lock" "$out/"
: > "$out/.deps-stubs"

while IFS= read -r manifest; do
  rel=$(dirname "${manifest#"$src"/}")
  mkdir -p "$out/$rel/src"
  cp "$manifest" "$out/$rel/Cargo.toml"
  # A build script that runs the wasm builder is replaced by an empty one: the
  # builder would build the stub runtime for wasm and fail. The final stage has
  # the real script (it is listed as a stub, so the final stage removes it
  # before copying the sources). Other build scripts are copied, so the build
  # dependencies they need are built here.
  if [[ -f "$src/$rel/build.rs" ]]; then
    if grep -q 'WasmBuilder' "$src/$rel/build.rs"; then
      printf 'fn main() {}\n' > "$out/$rel/build.rs"
      echo "$rel/build.rs" >> "$out/.deps-stubs"
    else
      cp "$src/$rel/build.rs" "$out/$rel/build.rs"
    fi
  fi
  targets=0
  if [[ -f "$src/$rel/src/lib.rs" ]]; then
    : > "$out/$rel/src/lib.rs"
    echo "$rel/src/lib.rs" >> "$out/.deps-stubs"
    targets=$((targets + 1))
  fi
  if [[ -f "$src/$rel/src/main.rs" ]]; then
    printf 'fn main() {}\n' > "$out/$rel/src/main.rs"
    echo "$rel/src/main.rs" >> "$out/.deps-stubs"
    targets=$((targets + 1))
  fi
  if [[ $targets -eq 0 ]]; then
    echo "make-deps-skeleton: $rel has neither src/lib.rs nor src/main.rs; add its target here" >&2
    exit 1
  fi
done < <(find "$src" -name Cargo.toml -not -path '*/target/*' -not -path "$src/Cargo.toml" | sort)
