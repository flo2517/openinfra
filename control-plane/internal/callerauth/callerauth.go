// Package callerauth is the single place the signed-request format of
// ADR-067 lives: the caller (a tenant's client) signs a request to a provider
// Agent, and the Agent verifies it. The Go side signs and builds the vectors
// the Rust verifier (provider-agent agent-core `callerauth`) is tested
// against, so the two cannot drift by re-implementing the formula.
//
// # Signed message
//
//	digest = sha256("openinfra-caller-request-v1\0" || genesis_hash || lease_id || nonce || expires_at || sha256(body))
//
// genesis_hash is the chain's 32-byte genesis hash (no cross-chain replay),
// lease_id and expires_at are fixed 8-byte little-endian u64 values, nonce is
// 16 bytes, and the body is hashed, not embedded, so the signed message is a
// fixed 32 + 8 + 16 + 8 + 32 bytes plus the domain prefix. The same pattern
// as ADR-045 Amendment 1's consumer signature (internal/envelopesig).
//
// # Signature wire shape
//
// One scheme tag byte followed by the 64-byte signature. The account's 32
// bytes are the public key, so the lease's recorded `consumer` verifies
// directly (ADR-045 §1). Only the Ed25519 tag is accepted by the Agent for
// now: Sr25519 verification is not in the Agent's dependency set and is
// refused explicitly rather than skipped.
//
// # What this is not
//
// Not a transport: the caller pins the Agent's key separately (ADR-067 §1.1).
// Not on-chain: nothing here touches a pallet, and the chain never sees the
// signature.
package callerauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"
)

// DomainPrefix is the NUL-terminated domain string the digest starts with.
const DomainPrefix = "openinfra-caller-request-v1\x00"

// NonceLen is the length of a request nonce in bytes.
const NonceLen = 16

// SchemeEd25519 and SchemeSr25519 are the scheme tags, matching
// walletlogin.Scheme and the chain's MultiSignature order.
const (
	SchemeEd25519 byte = 0
	SchemeSr25519 byte = 1
)

// sr25519SigningContext is Substrate's signing context. Wallets and
// Polkadot.js sign with it, so the Agent must verify with it too.
var sr25519SigningContext = []byte("substrate")

// Request is one signed request from a caller to an Agent.
type Request struct {
	Account   [32]byte // the caller's chain account; for Ed25519 this is the public key
	LeaseID   uint64
	Nonce     [NonceLen]byte
	ExpiresAt uint64 // unix seconds
	BodyHash  [32]byte
	Signature []byte // scheme tag || 64-byte signature
}

// Digest returns the 32-byte message the caller signs.
func Digest(genesisHash [32]byte, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) [32]byte {
	bodyHash := sha256.Sum256(body)
	h := sha256.New()
	h.Write([]byte(DomainPrefix))
	h.Write(genesisHash[:])
	var u [8]byte
	binary.LittleEndian.PutUint64(u[:], leaseID)
	h.Write(u[:])
	h.Write(nonce[:])
	binary.LittleEndian.PutUint64(u[:], expiresAt)
	h.Write(u[:])
	h.Write(bodyHash[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Sign builds a request signed with an Ed25519 private key. The account is
// derived from the key's public half, so a caller cannot sign as another
// account.
func Sign(priv ed25519.PrivateKey, genesisHash [32]byte, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) (Request, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Request{}, errors.New("callerauth: private key has the wrong length")
	}
	var req Request
	copy(req.Account[:], priv.Public().(ed25519.PublicKey))
	req.LeaseID = leaseID
	req.Nonce = nonce
	req.ExpiresAt = expiresAt
	req.BodyHash = sha256.Sum256(body)
	digest := Digest(genesisHash, leaseID, nonce, expiresAt, body)
	sig := ed25519.Sign(priv, digest[:])
	req.Signature = append([]byte{SchemeEd25519}, sig...)
	return req, nil
}

// SignSr25519 builds a request signed with an Sr25519 secret key, using
// Substrate's signing context over the same 32-byte digest.
func SignSr25519(sk *schnorrkel.SecretKey, genesisHash [32]byte, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) (Request, error) {
	pub, err := sk.Public()
	if err != nil {
		return Request{}, err
	}
	var req Request
	req.Account = pub.Encode()
	req.LeaseID = leaseID
	req.Nonce = nonce
	req.ExpiresAt = expiresAt
	req.BodyHash = sha256.Sum256(body)
	digest := Digest(genesisHash, leaseID, nonce, expiresAt, body)
	sig, err := sk.Sign(schnorrkel.NewSigningContext(sr25519SigningContext, digest[:]))
	if err != nil {
		return Request{}, err
	}
	encoded := sig.Encode()
	req.Signature = append([]byte{SchemeSr25519}, encoded[:]...)
	return req, nil
}

// Verify checks the signature of req against its account. It is the Go
// mirror of the Agent's check, used by tests; the Agent's verifier is the
// authority at runtime.
func Verify(req Request, genesisHash [32]byte, body []byte) error {
	if sha256.Sum256(body) != req.BodyHash {
		return errors.New("callerauth: body does not match the signed hash")
	}
	if len(req.Signature) != 1+ed25519.SignatureSize {
		return fmt.Errorf("callerauth: signature length %d", len(req.Signature))
	}
	digest := Digest(genesisHash, req.LeaseID, req.Nonce, req.ExpiresAt, body)
	switch req.Signature[0] {
	case SchemeEd25519:
		if !ed25519.Verify(ed25519.PublicKey(req.Account[:]), digest[:], req.Signature[1:]) {
			return errors.New("callerauth: signature does not verify")
		}
		return nil
	case SchemeSr25519:
		pub, err := schnorrkel.NewPublicKey(req.Account)
		if err != nil {
			return errors.New("callerauth: account is not an Sr25519 key")
		}
		var raw [schnorrkel.SignatureSize]byte
		copy(raw[:], req.Signature[1:])
		var sig schnorrkel.Signature
		if err := sig.Decode(raw); err != nil {
			return errors.New("callerauth: signature does not decode")
		}
		ok, err := pub.Verify(&sig, schnorrkel.NewSigningContext(sr25519SigningContext, digest[:]))
		if err != nil || !ok {
			return errors.New("callerauth: signature does not verify")
		}
		return nil
	default:
		return fmt.Errorf("callerauth: scheme %d not accepted", req.Signature[0])
	}
}
