package hybridkem

import "encoding/binary"

// EnvelopeInfoDomain is ADR-045 §3's envelope context domain: the HPKE info
// bound into the key schedule is domain || genesis_hash || lease_id. The
// NUL-terminated 26-byte string; the NUL is part of the domain.
const EnvelopeInfoDomain = "openinfra-spec-envelope-v2\x00"

// EnvelopeInfo composes ADR-045 §3's envelope info: the domain, the 32-byte
// genesis hash, and the lease id as the chain's fixed 8-byte little-endian
// u64 (the same encoding the chain's storage keys and extrinsic arguments
// use). An envelope sealed under one (genesis, lease) fails to open under
// any other -- the cross-lease / cross-chain replay protection ADR-045 §3's
// threat table names.
//
// This is the repository's SINGLE pinned composition of the info: the tenant
// client (issue #229 slice 2, cmd/tenantctl) seals with it, and the Agent's
// Rust mirror (provider-agent/crates/agent-chain's hybridkem module,
// envelope_info) opens with a byte-identical one -- the committed
// cross-language vectors (crosslang_test.go + the Agent's vector tests) pin
// the two together. Seal/Open themselves bind whatever info they are given;
// this function is the only place the composition lives.
func EnvelopeInfo(genesis [32]byte, leaseID uint64) []byte {
	out := make([]byte, 0, len(EnvelopeInfoDomain)+40)
	out = append(out, EnvelopeInfoDomain...)
	out = append(out, genesis[:]...)
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], leaseID)
	return append(out, id[:]...)
}
