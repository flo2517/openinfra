// Package callerauth is the single place the signed-request format of
// ADR-067 lives: a tenant's caller signs a request to a provider Agent, and
// the Agent verifies it. The Go side signs and builds the vectors the Rust
// verifier (provider-agent agent-core `callerauth`) is tested against, so the
// two cannot drift by re-implementing the formula.
//
// Scope: this authenticates tenant callers only. Control Plane authentication
// is unchanged.
//
// # Signed message
//
//	digest = sha256("openinfra-caller-request-v1\0" || genesis_hash || provider || method_len || method || lease_id || nonce || expires_at || sha256(body))
//
// genesis_hash is the chain's 32-byte genesis hash (no cross-chain replay).
// provider is the receiving Agent's provider account (audience: a request for
// one Agent cannot be replayed to another). method is the RPC or method the
// request is for, 1 to 64 bytes, prefixed by its one-byte length (a request
// for one method cannot be replayed as another). lease_id and expires_at are
// fixed 8-byte little-endian u64 values, nonce is 16 bytes, and the body is
// hashed, not embedded.
//
// # Signature wire shape
//
// One scheme tag byte followed by the signature: 0 = Ed25519, 1 = Sr25519
// (Substrate's `substrate` signing context). The caller's account 32 bytes are
// the public key, so the lease's recorded `consumer` verifies directly
// (ADR-045 §1). The tags match walletlogin.Scheme.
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

// MaxMethodLen bounds the method name a request may carry.
const MaxMethodLen = 64

// Scheme tags.
const (
	SchemeEd25519 byte = 0
	SchemeSr25519 byte = 1
)

// sr25519SigningContext is Substrate's signing context. Wallets and
// Polkadot.js sign with it, so the Agent must verify with it too.
var sr25519SigningContext = []byte("substrate")

// Request is one signed request from a caller to an Agent.
type Request struct {
	Account   [32]byte // the caller's chain account; for Ed25519 and Sr25519 this is the public key
	Provider  [32]byte // the receiving Agent's provider account (the audience)
	Method    string   // the RPC or method the request is for
	LeaseID   uint64
	Nonce     [NonceLen]byte
	ExpiresAt uint64 // unix seconds
	BodyHash  [32]byte
	Signature []byte // scheme tag || signature
	// Source is the caller's address as the server saw it. The server sets it; it is not signed or read from the wire.
	Source string
}

func validMethod(method string) error {
	if len(method) == 0 || len(method) > MaxMethodLen {
		return fmt.Errorf("callerauth: method must be 1 to %d bytes", MaxMethodLen)
	}
	return nil
}

// Digest returns the 32-byte message the caller signs. The method must already
// have been checked with validMethod.
func Digest(genesisHash [32]byte, provider [32]byte, method string, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) [32]byte {
	bodyHash := sha256.Sum256(body)
	h := sha256.New()
	h.Write([]byte(DomainPrefix))
	h.Write(genesisHash[:])
	h.Write(provider[:])
	h.Write([]byte{byte(len(method))})
	h.Write([]byte(method))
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
func Sign(priv ed25519.PrivateKey, genesisHash [32]byte, provider [32]byte, method string, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) (Request, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Request{}, errors.New("callerauth: private key has the wrong length")
	}
	if err := validMethod(method); err != nil {
		return Request{}, err
	}
	var req Request
	copy(req.Account[:], priv.Public().(ed25519.PublicKey))
	req.Provider = provider
	req.Method = method
	req.LeaseID = leaseID
	req.Nonce = nonce
	req.ExpiresAt = expiresAt
	req.BodyHash = sha256.Sum256(body)
	digest := Digest(genesisHash, provider, method, leaseID, nonce, expiresAt, body)
	sig := ed25519.Sign(priv, digest[:])
	req.Signature = append([]byte{SchemeEd25519}, sig...)
	return req, nil
}

// SignSr25519 builds a request signed with an Sr25519 secret key, using
// Substrate's signing context over the same 32-byte digest.
func SignSr25519(sk *schnorrkel.SecretKey, genesisHash [32]byte, provider [32]byte, method string, leaseID uint64, nonce [NonceLen]byte, expiresAt uint64, body []byte) (Request, error) {
	if err := validMethod(method); err != nil {
		return Request{}, err
	}
	pub, err := sk.Public()
	if err != nil {
		return Request{}, err
	}
	var req Request
	req.Account = pub.Encode()
	req.Provider = provider
	req.Method = method
	req.LeaseID = leaseID
	req.Nonce = nonce
	req.ExpiresAt = expiresAt
	req.BodyHash = sha256.Sum256(body)
	digest := Digest(genesisHash, provider, method, leaseID, nonce, expiresAt, body)
	sig, err := sk.Sign(schnorrkel.NewSigningContext(sr25519SigningContext, digest[:]))
	if err != nil {
		return Request{}, err
	}
	encoded := sig.Encode()
	req.Signature = append([]byte{SchemeSr25519}, encoded[:]...)
	return req, nil
}

// Verify checks the signature of req against its account. It is the Go
// mirror of the Agent's check. The queue node runs it at runtime on its own
// loopback listener; the Agent's verifier remains the authority for tenant RPCs.
func Verify(req Request, genesisHash [32]byte, body []byte) error {
	return VerifyUnder(req, genesisHash, body, req.Account)
}

// VerifyUnder checks the signature of req against key, the key in force for req's account. The account is
// the identity; its present key can differ after a rotation, and the signature must be under that one.
func VerifyUnder(req Request, genesisHash [32]byte, body []byte, key [32]byte) error {
	if sha256.Sum256(body) != req.BodyHash {
		return errors.New("callerauth: body does not match the signed hash")
	}
	if err := validMethod(req.Method); err != nil {
		return err
	}
	if len(req.Signature) != 1+ed25519.SignatureSize {
		return fmt.Errorf("callerauth: signature length %d", len(req.Signature))
	}
	digest := Digest(genesisHash, req.Provider, req.Method, req.LeaseID, req.Nonce, req.ExpiresAt, body)
	switch req.Signature[0] {
	case SchemeEd25519:
		if !ed25519.Verify(ed25519.PublicKey(key[:]), digest[:], req.Signature[1:]) {
			return errors.New("callerauth: signature does not verify")
		}
		return nil
	case SchemeSr25519:
		pub, err := schnorrkel.NewPublicKey(key)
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
