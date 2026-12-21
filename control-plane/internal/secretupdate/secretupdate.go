// Package secretupdate holds the single definition of ADR-051 §4's signed
// SecretUpdate: the signed digest, the HPKE info that binds a sealed update to
// one lease, secret and version, and the composite signature's context. The
// tenant side signs with it and the verifiers check with it, so the formula
// lives in one place and cannot drift.
//
// This package is the Stage 2 contract primitive only. It does not PUT to the
// mailbox, does not open envelopes and does not write any secret mount; those
// are later slices of ADR-051 Stage 2.
//
// # Signed digest (ADR-051 §4, "Signature")
//
//	digest = sha256("openinfra-secret-update-sig-v1\0" || genesis || lease_id || secret_id || version || not_after_block || sha256(envelope))
//
// `genesis` is the chain's 32-byte genesis hash (ADR-012 §4), `lease_id`,
// `version` and `not_after_block` are fixed 8-byte little-endian u64 values
// (the same encoding the envelope signature of ADR-045 Amendment 1 uses),
// `secret_id` is sha256 of the secret name, and the envelope is hashed as its
// exact stored bytes. The composite TSI signature (ADR-050 §1) signs this
// 32-byte digest under CompositeContext.
//
// # HPKE info (ADR-051 §4, "Envelope")
//
//	info = "openinfra-secret-update-v1\0" || genesis || lease_id (u64 LE) || secret_id || version (u64 LE)
//
// An update sealed for one lease, secret or version does not open under
// another, and an update sealed under another genesis does not open at all.
package secretupdate

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/openinfra/network/internal/compositesig"
)

const (
	// DigestPrefix is the NUL-terminated domain prefix of the signed digest.
	DigestPrefix = "openinfra-secret-update-sig-v1\x00"
	// InfoPrefix is the NUL-terminated domain prefix of the HPKE info.
	InfoPrefix = "openinfra-secret-update-v1\x00"
	// CompositeContext is the composite signature's surface context. It
	// differs from every other surface's context, so a TSI signature never
	// verifies as an event, metering, join or release signature.
	CompositeContext = "openinfra/secret-update/v1"
)

// ErrSignatureInvalid is returned when the composite TSI signature does not
// verify over the digest of the given fields.
var ErrSignatureInvalid = errors.New("secretupdate: TSI signature does not verify")

// SecretID is the secret's identifier on the wire: sha256 of its name. The
// name itself travels only inside the sealed envelope (ADR-051 §4).
func SecretID(name string) [32]byte {
	return sha256.Sum256([]byte(name))
}

// SigningDigest is the 32-byte digest the composite TSI signature covers.
func SigningDigest(genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope []byte) [32]byte {
	envelopeHash := sha256.Sum256(envelope)
	h := sha256.New()
	h.Write([]byte(DigestPrefix))
	h.Write(genesis[:])
	h.Write(u64LE(leaseID))
	h.Write(secretID[:])
	h.Write(u64LE(version))
	h.Write(u64LE(notAfterBlock))
	h.Write(envelopeHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Info is the HPKE info for sealing one SecretUpdate to the provider's key.
func Info(genesis [32]byte, leaseID uint64, secretID [32]byte, version uint64) []byte {
	out := make([]byte, 0, len(InfoPrefix)+32+8+32+8)
	out = append(out, InfoPrefix...)
	out = append(out, genesis[:]...)
	out = append(out, u64LE(leaseID)...)
	out = append(out, secretID[:]...)
	out = append(out, u64LE(version)...)
	return out
}

// Sign produces the composite TSI signature over the update's digest.
func Sign(key *compositesig.PrivateKey, genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope []byte) ([]byte, error) {
	digest := SigningDigest(genesis, leaseID, secretID, version, notAfterBlock, envelope)
	return key.Sign(CompositeContext, digest[:])
}

// Verify checks the composite TSI signature against the digest of the given
// fields. tsiPublicKey must be the TSI public key from the spec the lease was
// committed with, never a key the mailbox supplies (ADR-051 §4 step 2).
func Verify(tsiPublicKey []byte, genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope, signature []byte) error {
	digest := SigningDigest(genesis, leaseID, secretID, version, notAfterBlock, envelope)
	if err := compositesig.Verify(tsiPublicKey, CompositeContext, digest[:], signature); err != nil {
		return ErrSignatureInvalid
	}
	return nil
}

func u64LE(v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return b[:]
}
