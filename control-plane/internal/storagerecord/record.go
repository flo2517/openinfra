// Package storagerecord signs and verifies the storage node record of ADR-068
// Amendment 3: the address at which a provider serves storage, signed with the
// provider's present key, so that a tenant can find a node without being told.
// The layout is byte-for-byte the Rust side (agent-core/src/storage_record.rs),
// and both sides are checked by the same committed vector.
//
// Wire layout, big-endian; the signature covers Domain || body:
//
//	body = format_version u32 (= 1)
//	     || chain_genesis [32]
//	     || provider_account [32]
//	     || provider_public_key [32]
//	     || signed_at u64 (unix seconds)
//	     || address_len u32 || address (printable ASCII, 1..=256 bytes)
//	wire = body || signature [64]
package storagerecord

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
)

// Domain separates the record's signature from every other signature.
const Domain = "openinfra-storage-record-v1\x00"

const (
	FormatVersion   = 1
	MaxAddressBytes = 256
	MaxRecordBytes  = 1024
	// MaxLifetimeSecs: a record is valid at most one day after signed_at.
	MaxLifetimeSecs = 86400
	// MaxFutureSkewSecs: a signed_at further in the future is refused.
	MaxFutureSkewSecs = 60

	// headerBytes are the fields before the address.
	headerBytes = 4 + 32 + 32 + 32 + 8 + 4
)

// Errors mirror the Rust StorageRecordError variants, in the same order.
var (
	ErrTooLarge           = errors.New("storagerecord: the record is larger than the bound")
	ErrMalformed          = errors.New("storagerecord: the record is truncated or has trailing bytes")
	ErrUnsupportedVersion = errors.New("storagerecord: format version not supported")
	ErrWrongChain         = errors.New("storagerecord: the record belongs to another chain")
	ErrBadAddress         = errors.New("storagerecord: the address is empty, too long, or not printable ASCII")
	ErrBadSignature       = errors.New("storagerecord: the signature does not verify against the record's key")
	ErrFromTheFuture      = errors.New("storagerecord: signed_at is more than the clock tolerance in the future")
	ErrExpired            = errors.New("storagerecord: the record has expired")
)

// Record is a storage node record.
type Record struct {
	ChainGenesis [32]byte
	// Account names the provider; PublicKey is the key it signs with now, which
	// differs after a rotation (ADR-049 Amendment 6).
	Account   [32]byte
	PublicKey [32]byte
	SignedAt  uint64
	Address   string
}

func (r Record) body() ([]byte, error) {
	if !validAddress([]byte(r.Address)) {
		return nil, ErrBadAddress
	}
	out := make([]byte, 0, headerBytes+len(r.Address))
	out = binary.BigEndian.AppendUint32(out, FormatVersion)
	out = append(out, r.ChainGenesis[:]...)
	out = append(out, r.Account[:]...)
	out = append(out, r.PublicKey[:]...)
	out = binary.BigEndian.AppendUint64(out, r.SignedAt)
	out = binary.BigEndian.AppendUint32(out, uint32(len(r.Address))) //nolint:gosec // at most 256
	return append(out, r.Address...), nil
}

// Sign returns the wire record. key must be the private half of r.PublicKey.
func (r Record) Sign(key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || [32]byte(key.Public().(ed25519.PublicKey)) != r.PublicKey {
		return nil, ErrBadSignature
	}
	body, err := r.body()
	if err != nil {
		return nil, err
	}
	return append(body, ed25519.Sign(key, append([]byte(Domain), body...))...), nil
}

// Verify parses and checks a wire record, in the same order as the Rust side:
// size, layout, version, chain genesis, address, signature, then the time
// window against now (unix seconds).
//
// A verified record proves only that the holder of PublicKey wrote it. The
// caller checks, in finalized state, that PublicKey is Account's present key
// and that the provider is Verified or Active, and applies the address rules
// of ADR-013 §5 before it dials.
func Verify(wire []byte, chainGenesis [32]byte, now uint64) (Record, error) {
	var r Record
	if len(wire) > MaxRecordBytes {
		return r, ErrTooLarge
	}
	if len(wire) < headerBytes+ed25519.SignatureSize {
		return r, ErrMalformed
	}
	body, signature := wire[:len(wire)-ed25519.SignatureSize], wire[len(wire)-ed25519.SignatureSize:]
	if binary.BigEndian.Uint32(body) != FormatVersion {
		return r, ErrUnsupportedVersion
	}
	if uint64(binary.BigEndian.Uint32(body[headerBytes-4:])) != uint64(len(body)-headerBytes) {
		return r, ErrMalformed
	}
	copy(r.ChainGenesis[:], body[4:])
	copy(r.Account[:], body[36:])
	copy(r.PublicKey[:], body[68:])
	r.SignedAt = binary.BigEndian.Uint64(body[100:])
	if r.ChainGenesis != chainGenesis {
		return Record{}, ErrWrongChain
	}
	if !validAddress(body[headerBytes:]) {
		return Record{}, ErrBadAddress
	}
	r.Address = string(body[headerBytes:])
	if !ed25519.Verify(r.PublicKey[:], append([]byte(Domain), body...), signature) {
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

func validAddress(address []byte) bool {
	if len(address) == 0 || len(address) > MaxAddressBytes {
		return false
	}
	for _, c := range address {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
