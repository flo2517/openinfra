// Package envelopesig implements ADR-045 Amendment 1's consumer signature
// for PutEnvelope (issue #300 item 1): the mailbox accepts an envelope only
// when the PUT carries a signature by the finalized lease's `consumer`, and
// this package is the SINGLE place the signed message and the signature's
// wire shape live -- the tenant side (internal/tenantclient, cmd/tenantctl)
// signs with it, the mailbox (internal/mailbox) verifies with it, so the two
// cannot drift by re-implementing the formula.
//
// # The signed message (ADR-045 Amendment 1's table, piece 1)
//
//	digest = sha256("openinfra-envelope-signature-v1\0" || genesis_hash || lease_id || sha256(envelope))
//
// where `genesis_hash` is the chain's 32-byte genesis block hash (no
// cross-chain replay -- the same binding hybridkem.EnvelopeInfo carries into
// the envelope's HPKE info), `lease_id` is the lease id as the chain's
// fixed 8-byte little-endian u64 (no cross-lease replay), and the envelope's
// hash is over the EXACT stored bytes (any tampering with them invalidates
// the signature; signing the HASH, not the envelope, keeps the signed
// message bounded at 104 bytes whatever the envelope's size -- the envelope
// itself is bounded to 256 KiB by the mailbox anyway). The NUL-terminated
// domain prefix is the practice of §2's `openinfra-spec-v2` and §3's
// envelope `info`: a signature for one purpose never verifies for another.
//
// # The signature's wire shape (piece 3)
//
// The runtime's MultiSignature shape over AccountId32: one scheme tag byte
// (0 = Ed25519, 1 = Sr25519 -- walletlogin.Scheme's values, the two schemes
// ADR-014's wallet login already accepts) followed by the 64-byte signature.
// The account's 32 bytes ARE the public key for both schemes, so the lease's
// recorded `consumer` verifies directly -- no new key, no registration, no
// storage (ADR-045 §1). Verification delegates to walletlogin.VerifySignature
// -- the chain's own signature semantics, reused, not re-implemented (the
// ADR's "no new crypto"; ADR-048 holds: Ed25519/Sr25519 only, an unknown tag
// never verifies).
//
// # What this is NOT
//
// Not an on-chain mechanism: the signature is verified off-chain by the
// mailbox and the chain never sees it (Amendment 1's "nothing on-chain
// changes" -- no new call, no new storage, no fee surface). Not the envelope
// itself: the signature rides alongside the envelope in the PUT's headers
// (the mailbox HTTP contract gains the field; the envelope's bytes stay
// exactly what was sealed -- the signature covers their hash, it is never
// part of them).
package envelopesig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/openinfra/network/internal/walletlogin"
)

// DomainPrefix is the signature's domain-separation prefix: the
// NUL-terminated 32-byte string "openinfra-envelope-signature-v1\0" (the NUL
// is part of the domain). ADR-045 Amendment 1 names it verbatim.
const DomainPrefix = "openinfra-envelope-signature-v1\x00"

// SignatureHeader is the HTTP header the consumer signature rides in on a
// PutEnvelope (ADR-045 Amendment 1: the mailbox's HTTP contract gains the
// field; the mailbox is the only consumer of its own PUT shape). The value
// is the hex of the wire shape below -- one definition, shared by the
// signing side (tenantclient) and the verifying side (mailbox), so the two
// cannot drift on the header's name.
const SignatureHeader = "X-OpenInfra-Consumer-Signature"

// SignatureLen is the wire shape's size: one scheme tag byte + the 64-byte
// signature (the runtime's MultiSignature shape over AccountId32).
const SignatureLen = 1 + 64

// Digest builds the signed digest:
//
//	sha256(DomainPrefix || genesis || leaseID (LE u64) || sha256(envelope))
//
// -- ADR-045 Amendment 1's table, piece 1. Every piece is chain-bound: the
// genesis blocks cross-chain replay, the lease id blocks cross-lease replay,
// the envelope hash blocks tampering with the stored bytes, and the bounded
// 104-byte preimage keeps the signed message independent of the envelope's
// size.
func Digest(genesis [32]byte, leaseID uint64, envelope []byte) [32]byte {
	inner := sha256.Sum256(envelope)
	h := sha256.New()
	h.Write([]byte(DomainPrefix))
	h.Write(genesis[:])
	var leaseIDBytes [8]byte
	binary.LittleEndian.PutUint64(leaseIDBytes[:], leaseID)
	h.Write(leaseIDBytes[:])
	h.Write(inner[:])
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// Sign signs the envelope for the lease's consumer with the tenant's
// Ed25519 key (the same key that signed schedule_workload -- ADR-045 §1's
// "no new key") and returns the wire shape: scheme tag 0 (Ed25519) ++
// 64-byte signature. The tenant client signs with this (tenantctl signs
// every PUT); the mailbox verifies with Verify.
func Sign(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, envelope []byte) []byte {
	digest := Digest(genesis, leaseID, envelope)
	signature := ed25519.Sign(key, digest[:])
	wire := make([]byte, 0, SignatureLen)
	wire = append(wire, byte(walletlogin.SchemeEd25519))
	return append(wire, signature...)
}

// Verify checks a wire-shaped signature (scheme tag ++ 64 bytes) against the
// lease's consumer account over the envelope's digest. It returns false for
// every malformed or unverifiable input -- a wrong-length signature, an
// unknown scheme tag (ADR-048: only Ed25519/Sr25519; nothing else in the
// runtime's MultiSignature this mailbox accepts), or a signature that does
// not verify -- never panics. The mailbox maps false to its named 403
// (the PUT's signature does not verify against the lease's consumer).
func Verify(genesis [32]byte, leaseID uint64, envelope []byte, consumer [32]byte, signature []byte) bool {
	if len(signature) != SignatureLen {
		return false
	}
	scheme := walletlogin.Scheme(signature[0])
	if scheme != walletlogin.SchemeEd25519 && scheme != walletlogin.SchemeSr25519 {
		return false
	}
	digest := Digest(genesis, leaseID, envelope)
	return walletlogin.VerifySignature(scheme, consumer, digest[:], signature[1:])
}
