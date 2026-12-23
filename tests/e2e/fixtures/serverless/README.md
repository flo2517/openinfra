# Function image fixture for suite 98 (ADR-077)

The canonical manifest `sha256:76a72d5c…` with its config and its one layer, as the image-layers
mirror serves them. The Agent accepts only the canonical serialization of a manifest, so Docker's
own bytes are not used. Suite 98 copies these blobs into a directory named by the bare hex digest
(the directory source's layout), checks each one against its digest, and declares the manifest digest.

Files:
- `fn-main.go`: the program in the layer (Go, CGO off). Default mode prints `ok:<body>|net=..|ro=..|tmp=..`.
- `build.sh`: rebuilds the three blobs from `fn-main.go`, byte for byte. It needs go1.24.7 (the pinned
  toolchain) and uses `-trimpath -buildvcs=false -ldflags=-buildid=`, sorted tar entries with root
  owner and zero mtimes, `gzip -n`, and a fixed epoch in the config.
- `blobs/sha256_<hex>`: the manifest, its config and its layer (a gzipped tar of the static binary).

Check (no write): `./build.sh --check` rebuilds into a temp dir and fails if the committed blobs differ.
Regenerate: `./build.sh` prints the manifest digest; suite 98's `fixture_manifest` must match it.
The rebuild was checked twice from two directories and gave the same digest.
