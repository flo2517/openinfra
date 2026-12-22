package secretupdate

import (
	"crypto/ed25519"
	"crypto/sha256"

	"github.com/openinfra/network/internal/walletlogin"
)

// ADR-051 §4 (Stage 2): the mailbox authenticates a SecretUpdate PUT as the
// lease's consumer, with the same wallet signature ADR-045 Amendment 1 uses for
// envelopes. The mailbox cannot read the TSI key (it lives in the sealed spec),
// so without this check anyone could PUT a forged update with a high version
// and block the tenant's real ones. The consumer signature stops that at the
// mailbox. The TSI signature is still checked by the Agent.
//
// # Signed digest
//
//	digest = sha256("openinfra-secret-update-consumer-v1\0" || genesis || lease_id || secret_id || version || not_after_block || sha256(envelope) || sha256(tsi_signature))
//
// The TSI signature is bound too. Without it, anyone who saw a valid PUT could
// resend it with a different TSI signature, and the mailbox would store that
// copy; the tenant's real PUT would then get 409 and the update would be lost.
//
// Integers are fixed 8-byte little-endian, as in Digest and the TSI digest. The
// domain prefix differs from both the envelope and the TSI prefixes, so a
// signature made for one surface never verifies on another.
//
// # Wire shape
//
// One scheme byte (0 = Ed25519, 1 = Sr25519) followed by the 64-byte
// signature, matching envelopesig.

// ConsumerDomainPrefix is the NUL-terminated domain of the consumer signature.
const ConsumerDomainPrefix = "openinfra-secret-update-consumer-v1\x00"

// ConsumerSignatureLen is the scheme byte plus a 64-byte signature.
const ConsumerSignatureLen = 1 + 64

// ConsumerDigest is the 32-byte digest the consumer signs.
func ConsumerDigest(genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope, tsiSignature []byte) [32]byte {
	inner := sha256.Sum256(envelope)
	tsiHash := sha256.Sum256(tsiSignature)
	h := sha256.New()
	h.Write([]byte(ConsumerDomainPrefix))
	h.Write(genesis[:])
	h.Write(u64LE(leaseID))
	h.Write(secretID[:])
	h.Write(u64LE(version))
	h.Write(u64LE(notAfterBlock))
	h.Write(inner[:])
	h.Write(tsiHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// VerifyConsumer reports whether signature is the lease consumer's signature
// over the update's digest. consumer is the lease's recorded account, read from
// finalized state. Any other key, scheme or length is refused.
func VerifyConsumer(genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope, tsiSignature []byte, consumer [32]byte, signature []byte) bool {
	if len(signature) != ConsumerSignatureLen {
		return false
	}
	scheme := walletlogin.Scheme(signature[0])
	if scheme != walletlogin.SchemeEd25519 && scheme != walletlogin.SchemeSr25519 {
		return false
	}
	digest := ConsumerDigest(genesis, leaseID, secretID, version, notAfterBlock, envelope, tsiSignature)
	return walletlogin.VerifySignature(scheme, consumer, digest[:], signature[1:])
}

// SignConsumer produces the consumer signature with an Ed25519 key. The tenant
// client uses it; tests use it to build forgeries and real updates.
func SignConsumer(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, secretID [32]byte, version, notAfterBlock uint64, envelope, tsiSignature []byte) []byte {
	digest := ConsumerDigest(genesis, leaseID, secretID, version, notAfterBlock, envelope, tsiSignature)
	sig := ed25519.Sign(key, digest[:])
	out := make([]byte, 0, ConsumerSignatureLen)
	out = append(out, byte(walletlogin.SchemeEd25519))
	return append(out, sig...)
}
