# testdata — reference runtime-metadata fixtures (issue #240)

`metadata-v14.bin`, `metadata-v15.bin`, `metadata-v16.bin` are the **real
metadata blobs this repository's runtime serves**, dumped from
`Runtime::metadata_at_version(14/15/16)` (polkadot-sdk 2606.0.0 ->
sp-metadata-ir, which reports `metadata_versions() = [14, 15, 16]`) by a
throwaway Rust test during the issue #240 review fix, and committed as the
reference fixtures for
`control-plane/internal/blockchainbridge/networkvalidatorround_test.go`.

Each file is the full `RuntimeMetadataPrefixed` blob: the 4-byte `meta`
magic, the one-byte metadata version, then the SCALE payload. The Go tests
parse them with the same version-aware walk the daemon runs against a live
chain (the daemon negotiates via `Metadata_metadata_versions` and picks the
highest supported version — 16 today — so `metadata-v16.bin` is the exact
blob `NetworkValidatorRoundLength` parses in production).

Why committed blobs and not only hand-built fixtures: the hand-built ones
encode what the frame-metadata 23.0.1 struct definitions say, and a shared
misreading of those definitions would pass both the parser and its fixtures
— which is exactly how the original "v14/v15/v16 share one layout" claim
survived to review. These blobs are production output and caught nothing
because the reader was already fixed; they exist so the next layout change
in frame-metadata fails here, at fixture-parse time, not in a daemon's
startup warning.

To regenerate after a runtime change (from `blockchain/`):

```sh
METADATA_DUMP_DIR=/tmp/metadata-dump cargo test -p openinfra-runtime \
  runtime_serves_the_metadata_versions_the_daemon_reader_parses
cp /tmp/metadata-dump/metadata-v1[456].bin \
  control-plane/internal/blockchainbridge/testdata/
```

That test (kept in the runtime's test module by this same change) also
pins the contract from the other side: it fails if the runtime ever stops
serving exactly [14, 15, 16], which is the version set
`supportedMetadataVersions` in `networkvalidatorround.go` parses.
