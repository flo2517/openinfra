// Package endpointrecord verifies the signed endpoint record of ADR-013
// amendment §2: an Agent's address and TLS key pin, signed with its own
// Ed25519 key, so a validator can reach a provider without the Control Plane.
// The layout is byte-for-byte the Rust side (agent-core/src/endpoint_record.rs),
// and both sides are checked by the same committed vector.
//
// Wire layout, big-endian; the signature covers RecordDomain || body:
//
//	body = format_version u32 (= 1)
//	     || chain_genesis [32]
//	     || provider_public_key [32]
//	     || signed_at u64 (unix seconds)
//	     || endpoint_len u32 || endpoint (printable ASCII, 1..=256 bytes)
//	     || ingress_kbps u64 || egress_kbps u64
//	     || key_pin [32]
//	wire = body || signature [64]
package endpointrecord

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

// RecordDomain separates the record signature from every other signature.
const RecordDomain = "openinfra-endpoint-record-v1\x00"

const (
	FormatVersion    = 1
	MaxEndpointBytes = 256
	MaxRecordBytes   = 1024
	// MaxLifetimeSecs: a record is valid at most one day after signed_at.
	MaxLifetimeSecs = 86400
	// MaxFutureSkewSecs: a signed_at further in the future is refused.
	MaxFutureSkewSecs = 60
	signatureLen      = ed25519.SignatureSize
)

// Errors mirror the Rust RecordError variants, in the same order.
var (
	ErrTooLarge           = errors.New("endpointrecord: the record is larger than the bound")
	ErrMalformed          = errors.New("endpointrecord: the record is truncated or has trailing bytes")
	ErrUnsupportedVersion = errors.New("endpointrecord: format version not supported")
	ErrWrongChain         = errors.New("endpointrecord: the record belongs to another chain")
	ErrBadEndpoint        = errors.New("endpointrecord: the endpoint is empty, too long, or not printable ASCII")
	ErrBadKey             = errors.New("endpointrecord: the provider public key is not a valid Ed25519 key")
	ErrBadSignature       = errors.New("endpointrecord: the signature does not verify against the provider's key")
	ErrFromTheFuture      = errors.New("endpointrecord: signed_at is more than the clock tolerance in the future")
	ErrExpired            = errors.New("endpointrecord: the record has expired")
)

// Record is a verified endpoint record.
type Record struct {
	ChainGenesis      [32]byte
	ProviderPublicKey [32]byte
	SignedAt          uint64
	Endpoint          string
	IngressKbps       uint64
	EgressKbps        uint64
	KeyPin            [32]byte
}

// Verify parses and checks a wire record, in the same order as the Rust side:
// size, layout, version, chain genesis, endpoint, key, signature, then the
// time window against now (unix seconds). The caller checks that the key is
// registered on chain.
func Verify(wire []byte, chainGenesis [32]byte, now uint64) (Record, error) {
	if len(wire) > MaxRecordBytes {
		return Record{}, ErrTooLarge
	}
	if len(wire) < signatureLen {
		return Record{}, ErrMalformed
	}
	body, sig := wire[:len(wire)-signatureLen], wire[len(wire)-signatureLen:]
	c := cursor{b: body}
	version, ok := c.u32()
	if !ok {
		return Record{}, ErrMalformed
	}
	if version != FormatVersion {
		return Record{}, ErrUnsupportedVersion
	}
	var r Record
	if r.ChainGenesis, ok = c.array32(); !ok {
		return Record{}, ErrMalformed
	}
	if r.ProviderPublicKey, ok = c.array32(); !ok {
		return Record{}, ErrMalformed
	}
	if r.SignedAt, ok = c.u64(); !ok {
		return Record{}, ErrMalformed
	}
	endpointLen, ok := c.u32()
	if !ok {
		return Record{}, ErrMalformed
	}
	endpointBytes, ok := c.take(int(endpointLen))
	if !ok {
		return Record{}, ErrMalformed
	}
	if r.IngressKbps, ok = c.u64(); !ok {
		return Record{}, ErrMalformed
	}
	if r.EgressKbps, ok = c.u64(); !ok {
		return Record{}, ErrMalformed
	}
	if r.KeyPin, ok = c.array32(); !ok {
		return Record{}, ErrMalformed
	}
	if c.at != len(body) {
		return Record{}, ErrMalformed
	}
	if r.ChainGenesis != chainGenesis {
		return Record{}, ErrWrongChain
	}
	if !validEndpoint(endpointBytes) {
		return Record{}, ErrBadEndpoint
	}
	r.Endpoint = string(endpointBytes)
	if len(r.ProviderPublicKey) != ed25519.PublicKeySize {
		return Record{}, ErrBadKey
	}
	message := append([]byte(RecordDomain), body...)
	if !ed25519.Verify(ed25519.PublicKey(r.ProviderPublicKey[:]), message, sig) {
		return Record{}, ErrBadSignature
	}
	if r.SignedAt > now+MaxFutureSkewSecs {
		return Record{}, ErrFromTheFuture
	}
	if now > r.SignedAt && now-r.SignedAt > MaxLifetimeSecs {
		return Record{}, ErrExpired
	}
	return r, nil
}

func validEndpoint(b []byte) bool {
	if len(b) == 0 || len(b) > MaxEndpointBytes {
		return false
	}
	for _, x := range b {
		if x < 0x21 || x > 0x7e {
			return false
		}
	}
	return true
}

type cursor struct {
	b  []byte
	at int
}

func (c *cursor) take(n int) ([]byte, bool) {
	if n < 0 || c.at+n > len(c.b) || c.at+n < c.at {
		return nil, false
	}
	out := c.b[c.at : c.at+n]
	c.at += n
	return out, true
}

func (c *cursor) u32() (uint32, bool) {
	b, ok := c.take(4)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint32(b), true
}

func (c *cursor) u64() (uint64, bool) {
	b, ok := c.take(8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

func (c *cursor) array32() ([32]byte, bool) {
	var out [32]byte
	b, ok := c.take(32)
	if !ok {
		return out, false
	}
	copy(out[:], b)
	return out, true
}
