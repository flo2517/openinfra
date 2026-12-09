// chainverify -- test-only E2E helper for tests/e2e/suites/60-agent-chain-verify.sh
// (issue #228 Phase A, ADR-044 §3). Not part of any component: it links the
// generated protocol types the same way the Control Plane's tools do, plus the
// two hash primitives the storage-key derivation needs (the same libraries the
// Go bridge uses -- OneOfOne/xxhash for twox128, golang.org/x/crypto/blake2b
// for blake2_128 -- so the keys below are byte-identical to the bridge's and
// to agent-chain's codec golden vectors).
module github.com/openinfra/network/tests/e2e/tools/chainverify

go 1.25.0

require (
	github.com/OneOfOne/xxhash v1.2.8
	github.com/openinfra/network/protocol/generated/go v0.0.0
	golang.org/x/crypto v0.55.0
	google.golang.org/grpc v1.83.2
)

require (
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace github.com/openinfra/network/protocol/generated/go => ../../../../protocol/generated/go
