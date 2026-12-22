// Package providerkey verifies a provider's key statement (ADR-053 Amendment 4,
// choice 4 as corrected). A statement binds the provider's composite key
// (Ed25519 plus ML-DSA-65, the compositesig format) to the chain's genesis, and is
// signed with that composite key. The chain holds only the Ed25519 half, so the
// reader checks that half against the chain for the lease, then the statement's
// composite signature, which covers both halves.
package providerkey

import (
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
)

// Context is the composite signature context of a key statement.
const Context = "openinfra/provider-key-statement/v1"

const (
	genesisLen = 32
	ed25519Len = 32
)

var (
	ErrGenesis      = errors.New("providerkey: statement is for another chain")
	ErrNotChainKey  = errors.New("providerkey: Ed25519 key does not match the chain's key for the provider")
	ErrSignature    = errors.New("providerkey: statement signature does not verify under both keys")
	ErrMalformed    = errors.New("providerkey: malformed statement")
	ErrParamSetUsed = errors.New("providerkey: statements use the Composite65 parameter set")
)

// Statement is a provider's key statement.
type Statement struct {
	Genesis   [32]byte
	Ed25519   [32]byte
	MLDSA     []byte
	Signature []byte
}

// message is what both halves sign: the genesis, then the composite public key.
func message(genesis, ed [32]byte, mldsa []byte) []byte {
	out := make([]byte, 0, genesisLen+ed25519Len+len(mldsa))
	out = append(out, genesis[:]...)
	out = append(out, ed[:]...)
	return append(out, mldsa...)
}

// Sign builds a statement for key, bound to genesis.
func Sign(key *compositesig.PrivateKey, genesis [32]byte) (Statement, error) {
	if key.ParamSet() != compositesig.Composite65 {
		return Statement{}, ErrParamSetUsed
	}
	pub := key.PublicKey()
	var ed [32]byte
	copy(ed[:], pub[:ed25519Len])
	mldsa := append([]byte(nil), pub[ed25519Len:]...)
	sig, err := key.Sign(Context, message(genesis, ed, mldsa))
	if err != nil {
		return Statement{}, fmt.Errorf("providerkey: sign: %w", err)
	}
	return Statement{Genesis: genesis, Ed25519: ed, MLDSA: mldsa, Signature: sig}, nil
}

// Encode returns the fixed layout: genesis, Ed25519 key, ML-DSA-65 key, signature.
func Encode(s Statement) ([]byte, error) {
	ps := compositesig.Composite65
	if len(s.MLDSA) != ps.PublicKeySize()-ed25519Len || len(s.Signature) != ps.SignatureSize() {
		return nil, ErrMalformed
	}
	out := make([]byte, 0, genesisLen+ed25519Len+len(s.MLDSA)+len(s.Signature))
	out = append(out, s.Genesis[:]...)
	out = append(out, s.Ed25519[:]...)
	out = append(out, s.MLDSA...)
	return append(out, s.Signature...), nil
}

// Decode parses the fixed layout, refusing any other length.
func Decode(b []byte) (Statement, error) {
	ps := compositesig.Composite65
	mldsaLen := ps.PublicKeySize() - ed25519Len
	want := genesisLen + ed25519Len + mldsaLen + ps.SignatureSize()
	if len(b) != want {
		return Statement{}, fmt.Errorf("%w: %d bytes, want %d", ErrMalformed, len(b), want)
	}
	var s Statement
	copy(s.Genesis[:], b[:genesisLen])
	copy(s.Ed25519[:], b[genesisLen:genesisLen+ed25519Len])
	s.MLDSA = append([]byte(nil), b[genesisLen+ed25519Len:genesisLen+ed25519Len+mldsaLen]...)
	s.Signature = append([]byte(nil), b[genesisLen+ed25519Len+mldsaLen:]...)
	return s, nil
}

// Verify checks the statement against the chain's Ed25519 key for the provider and
// the genesis the reader uses, then the composite signature over both halves. It
// returns the composite public key, under which every batch must verify.
func Verify(s Statement, chainEd25519, genesis [32]byte) ([]byte, error) {
	if s.Genesis != genesis {
		return nil, ErrGenesis
	}
	if s.Ed25519 != chainEd25519 {
		return nil, ErrNotChainKey
	}
	pub := make([]byte, 0, ed25519Len+len(s.MLDSA))
	pub = append(pub, s.Ed25519[:]...)
	pub = append(pub, s.MLDSA...)
	if err := compositesig.Verify(pub, Context, message(s.Genesis, s.Ed25519, s.MLDSA), s.Signature); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return pub, nil
}
