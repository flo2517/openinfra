// Package compositesig implements the composite Ed25519 + ML-DSA signature of
// ADR-050 §1 (stage 1 of the post-quantum plan, issue #262).
//
// # Construction
//
// A signature is valid only if BOTH components verify:
//
//   - the Ed25519 component (RFC 8032, pure Ed25519), and
//   - the ML-DSA component (FIPS 204, ML-DSA-65 or ML-DSA-87, pure mode, empty
//     FIPS 204 context string).
//
// Both components sign the same domain-separated message M':
//
//	M' = "openinfra-composite-v1\0" || paramset (1 byte) || len(ctx) (2 bytes, big endian) || ctx || message
//
// The prefix, the parameter-set byte and the caller's context are signed by
// both halves, so (a) a half cannot be stripped and replayed as a stand-alone
// Ed25519 or ML-DSA signature over the raw message, (b) a signature made for
// one parameter set never verifies under the other, and (c) a signature made
// for one surface (event log, metering, join challenge, ...) never verifies on
// another when the callers pass distinct contexts. The ctx argument is this
// repository's addition to the ADR text (which left the byte layout to the
// implementing PR); it is mandatory (non-empty, at most 255 bytes).
//
// # Byte layout (shared with the Rust mirror, provider-agent agent-core)
//
//	public key : ed25519_pk (32) || mldsa_pk (1952 for -65, 2592 for -87)
//	signature  : ed25519_sig (64) || mldsa_sig (3309 for -65, 4627 for -87)
//	seed       : ed25519_seed (32) || mldsa_seed (32)
//	short id   : blake2b-256(public key)   (ADR-050 §1: account / provider id)
//
// The parameter set is not serialised: it is implied by the public-key length
// (1984 bytes = Composite65, 2624 bytes = Composite87), and bound inside M'.
//
// Parameter sets (ADR-050 open question 1, accepted): Composite65 is the
// default; Composite87 is for validator, governance and CA keys.
//
// # Library choice (ADR-050 §3)
//
// Go standard library only: crypto/ed25519 and crypto/mldsa (Go >= 1.27), plus
// golang.org/x/crypto/blake2b for the short id. The Agent's Rust counterpart
// uses aws-lc-rs; committed cross-language vectors pin the two together.
package compositesig

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// Domain is the composite domain prefix (ADR-050 §1), including its NUL.
const Domain = "openinfra-composite-v1\x00"

// MaxContextLen bounds the caller context (it is length-prefixed on 16 bits
// but kept within the FIPS 204 context limit for future-proofing).
const MaxContextLen = 255

// SeedSize is the size of a composite private-key seed.
const SeedSize = ed25519.SeedSize + 32

// ParamSet identifies a composite parameter set.
type ParamSet byte

const (
	// Composite65 is Ed25519 + ML-DSA-65 (NIST category 3), the default.
	Composite65 ParamSet = 1
	// Composite87 is Ed25519 + ML-DSA-87 (NIST category 5), for validator,
	// governance and CA keys.
	Composite87 ParamSet = 2
)

// Errors returned by this package.
var (
	// ErrInvalidSignature is returned for every verification failure, whichever
	// component failed (no oracle on which half was wrong).
	ErrInvalidSignature = errors.New("compositesig: invalid signature")
	// ErrInvalidPublicKey is returned when a public key has an unknown length
	// or a component fails to parse.
	ErrInvalidPublicKey = errors.New("compositesig: invalid public key")
	// ErrInvalidContext is returned for an empty or oversized context.
	ErrInvalidContext = errors.New("compositesig: context must be 1..255 bytes")
	// ErrUnknownParamSet is returned for a ParamSet that is not defined.
	ErrUnknownParamSet = errors.New("compositesig: unknown parameter set")
)

func (p ParamSet) params() (mldsa.Parameters, error) {
	switch p {
	case Composite65:
		return mldsa.MLDSA65(), nil
	case Composite87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, ErrUnknownParamSet
}

// String names the parameter set.
func (p ParamSet) String() string {
	switch p {
	case Composite65:
		return "Ed25519+ML-DSA-65"
	case Composite87:
		return "Ed25519+ML-DSA-87"
	}
	return fmt.Sprintf("unknown(%d)", byte(p))
}

// PublicKeySize returns the composite public-key size, or 0 for an unknown set.
func (p ParamSet) PublicKeySize() int {
	params, err := p.params()
	if err != nil {
		return 0
	}
	return ed25519.PublicKeySize + params.PublicKeySize()
}

// SignatureSize returns the composite signature size, or 0 for an unknown set.
func (p ParamSet) SignatureSize() int {
	params, err := p.params()
	if err != nil {
		return 0
	}
	return ed25519.SignatureSize + params.SignatureSize()
}

// ParamSetOfPublicKey derives the parameter set from a public key's length.
func ParamSetOfPublicKey(pub []byte) (ParamSet, error) {
	for _, p := range []ParamSet{Composite65, Composite87} {
		if len(pub) == p.PublicKeySize() {
			return p, nil
		}
	}
	return 0, ErrInvalidPublicKey
}

// PrivateKey is a composite signing key. It is safe for concurrent use.
type PrivateKey struct {
	ps   ParamSet
	ed   ed25519.PrivateKey
	ml   *mldsa.PrivateKey
	seed [SeedSize]byte
}

// GenerateKey creates a fresh composite key from the system CSPRNG.
func GenerateKey(ps ParamSet) (*PrivateKey, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("compositesig: read randomness: %w", err)
	}
	return NewPrivateKey(ps, seed[:])
}

// NewPrivateKey derives a composite key from its 64-byte seed
// (ed25519_seed || mldsa_seed).
func NewPrivateKey(ps ParamSet, seed []byte) (*PrivateKey, error) {
	params, err := ps.params()
	if err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("compositesig: seed must be %d bytes, got %d", SeedSize, len(seed))
	}
	ml, err := mldsa.NewPrivateKey(params, seed[ed25519.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("compositesig: ML-DSA key: %w", err)
	}
	k := &PrivateKey{ps: ps, ed: ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), ml: ml}
	copy(k.seed[:], seed)
	return k, nil
}

// ParamSet returns the key's parameter set.
func (k *PrivateKey) ParamSet() ParamSet { return k.ps }

// Seed returns a copy of the 64-byte seed. Treat it as secret.
func (k *PrivateKey) Seed() []byte { return append([]byte(nil), k.seed[:]...) }

// Wipe zeroes the seed and the Ed25519 key held by k. The ML-DSA key comes
// from a library that exposes no way to clear it, so it is only released. k
// cannot sign after Wipe: use it only to take its public key, then call Wipe.
func (k *PrivateKey) Wipe() {
	for i := range k.seed {
		k.seed[i] = 0
	}
	for i := range k.ed {
		k.ed[i] = 0
	}
	k.ml = nil
}

// PublicKey returns the composite public key, ed25519_pk || mldsa_pk.
func (k *PrivateKey) PublicKey() []byte {
	pub := make([]byte, 0, k.ps.PublicKeySize())
	pub = append(pub, k.ed.Public().(ed25519.PublicKey)...)
	return append(pub, k.ml.PublicKey().Bytes()...)
}

// ShortID returns blake2b-256 of the public key (ADR-050 §1).
func (k *PrivateKey) ShortID() [32]byte { return ShortID(k.PublicKey()) }

// ShortID is the 32-byte identity of a composite public key (ADR-050 §1).
func ShortID(pub []byte) [32]byte { return blake2b.Sum256(pub) }

// Sign produces a composite signature over msg under the given surface
// context. The ML-DSA half is hedged (fresh randomness per FIPS 204); the
// Ed25519 half is deterministic.
func (k *PrivateKey) Sign(ctx string, msg []byte) ([]byte, error) {
	return k.sign(ctx, msg, false)
}

func (k *PrivateKey) sign(ctx string, msg []byte, deterministic bool) ([]byte, error) {
	m, err := framed(k.ps, ctx, msg)
	if err != nil {
		return nil, err
	}
	var mlSig []byte
	if deterministic {
		mlSig, err = k.ml.SignDeterministic(m, &mldsa.Options{})
	} else {
		mlSig, err = k.ml.Sign(rand.Reader, m, &mldsa.Options{})
	}
	if err != nil {
		return nil, fmt.Errorf("compositesig: ML-DSA sign: %w", err)
	}
	sig := make([]byte, 0, k.ps.SignatureSize())
	sig = append(sig, ed25519.Sign(k.ed, m)...)
	return append(sig, mlSig...), nil
}

// Verify reports whether sig is a valid composite signature over msg and ctx
// under pub. Both components must verify; every failure returns
// ErrInvalidSignature (or ErrInvalidPublicKey / ErrInvalidContext for bad
// inputs), never an indication of which half failed.
func Verify(pub []byte, ctx string, msg, sig []byte) error {
	ps, err := ParamSetOfPublicKey(pub)
	if err != nil {
		return err
	}
	params, _ := ps.params()
	mlPub, err := mldsa.NewPublicKey(params, pub[ed25519.PublicKeySize:])
	if err != nil {
		return ErrInvalidPublicKey
	}
	m, err := framed(ps, ctx, msg)
	if err != nil {
		return err
	}
	if len(sig) != ps.SignatureSize() {
		return ErrInvalidSignature
	}
	edOK := ed25519.Verify(ed25519.PublicKey(pub[:ed25519.PublicKeySize]), m, sig[:ed25519.SignatureSize])
	mlOK := mldsa.Verify(mlPub, m, sig[ed25519.SignatureSize:], &mldsa.Options{}) == nil
	if !edOK || !mlOK {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyEd25519Half checks only the Ed25519 half of a composite signature under the
// Ed25519 public key: the first ed25519.SignatureSize bytes, over the same framed message M' as
// the whole signature. A verifier that holds only the Ed25519 account key uses it as an entry
// filter. It is not a substitute for Verify, which checks both halves.
func VerifyEd25519Half(edPub []byte, ps ParamSet, ctx string, msg, sig []byte) error {
	if len(edPub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if ps.SignatureSize() == 0 || len(sig) != ps.SignatureSize() {
		return ErrInvalidSignature
	}
	m, err := framed(ps, ctx, msg)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(edPub), m, sig[:ed25519.SignatureSize]) {
		return ErrInvalidSignature
	}
	return nil
}

// framed builds M' (see the package comment).
func framed(ps ParamSet, ctx string, msg []byte) ([]byte, error) {
	if len(ctx) == 0 || len(ctx) > MaxContextLen {
		return nil, ErrInvalidContext
	}
	if _, err := ps.params(); err != nil {
		return nil, err
	}
	m := make([]byte, 0, len(Domain)+1+2+len(ctx)+len(msg))
	m = append(m, Domain...)
	m = append(m, byte(ps))
	m = binary.BigEndian.AppendUint16(m, uint16(len(ctx)))
	m = append(m, ctx...)
	return append(m, msg...), nil
}
