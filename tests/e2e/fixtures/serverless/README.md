# Function image fixture for suite 98 (ADR-077)

The canonical manifest `sha256:6ec19fc2…` with its config and its one layer, as the image-layers
mirror serves them. The Agent accepts only the canonical serialization of a manifest, so Docker's
own bytes are not used. Suite 98 copies these blobs into a directory named by the bare hex digest
(the directory source's layout), checks each one against its digest, and declares the manifest digest.

Files:
- `fn-main.go`: the program in the layer (Go, CGO off). Default mode prints `ok:<body>|net=..|ro=..|tmp=..`.
- `blobs/sha256_<hex>`: the manifest (405 bytes), its config (311 bytes) and its layer (2010232 bytes, a
  gzipped tar holding the program's static binary). One file is an extra 405-byte blob that no manifest in
  this folder names; it is kept as it was delivered and is not used by suite 98.

Build the program (for review, not run by the suite): `CGO_ENABLED=0 go build -o fn fn-main.go`.
Rebuilding does NOT reproduce the layer's digest byte-for-byte; the suite trusts the committed blobs
through their digests, not the build. Check the blobs with: `sha256sum blobs/*` (each name is its digest).
