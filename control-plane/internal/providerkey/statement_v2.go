package providerkey

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
)

// ContextV2 is the composite signature context of a version 2 key statement.
const ContextV2 = "openinfra/provider-key-statement/v2"

// StatementVersion is the format version a version 2 statement carries inside its signed bytes.
const StatementVersion uint32 = 2

const (
	accountLen  = 32
	counterLen  = 8
	versionLen  = 4
	headerLenV2 = versionLen + genesisLen + accountLen + counterLen
)

// ErrVersion refuses a statement that is not version 2. The Agent must be updated, so the message says so.
var ErrVersion = errors.New("providerkey: this key statement is an older format: update the Agent, then join again")

// ErrAccount is returned when the statement names another account than the one read from the chain.
var ErrAccount = errors.New("providerkey: statement is for another account")

// ErrCounter is returned when the statement's counter is not the chain's counter for the key in force. A rotation changes
// the counter, so the statement is refused in either direction.
var ErrCounter = errors.New("providerkey: statement counter is not the chain's counter for the key in force")

// StatementV2 is a provider's key statement, version 2: the account and the rotation counter are signed with the key, so
// a statement cannot be re-used for another account or for a key that the chain has since replaced.
type StatementV2 struct {
	Genesis   [32]byte
	Account   [32]byte
	Rotations uint64
	Ed25519   [32]byte
	MLDSA     []byte
	Signature []byte
}

// ChainKey is the chain's state for a provider's account, read at one finalized head: the key in force and the counter.
type ChainKey struct {
	Present   [32]byte
	Rotations uint64
}

// bodyV2 is what both halves sign: version, genesis, account, counter, then the composite public key.
func bodyV2(genesis, account [32]byte, rotations uint64, ed [32]byte, mldsa []byte) []byte {
	out := make([]byte, 0, headerLenV2+ed25519Len+len(mldsa))
	var version [versionLen]byte
	binary.BigEndian.PutUint32(version[:], StatementVersion)
	out = append(out, version[:]...)
	out = append(out, genesis[:]...)
	out = append(out, account[:]...)
	var counter [counterLen]byte
	binary.BigEndian.PutUint64(counter[:], rotations)
	out = append(out, counter[:]...)
	out = append(out, ed[:]...)
	return append(out, mldsa...)
}

// SignV2 builds a version 2 statement for key, bound to genesis, account and the counter the key is in force at.
func SignV2(key *compositesig.PrivateKey, genesis, account [32]byte, rotations uint64) (StatementV2, error) {
	if key.ParamSet() != compositesig.Composite65 {
		return StatementV2{}, ErrParamSetUsed
	}
	pub := key.PublicKey()
	var ed [32]byte
	copy(ed[:], pub[:ed25519Len])
	mldsa := append([]byte(nil), pub[ed25519Len:]...)
	sig, err := key.Sign(ContextV2, bodyV2(genesis, account, rotations, ed, mldsa))
	if err != nil {
		return StatementV2{}, fmt.Errorf("providerkey: sign: %w", err)
	}
	return StatementV2{Genesis: genesis, Account: account, Rotations: rotations, Ed25519: ed, MLDSA: mldsa, Signature: sig}, nil
}

// EncodeV2 returns the fixed layout: version, genesis, account, counter, Ed25519 key, ML-DSA-65 key, signature.
func EncodeV2(s StatementV2) ([]byte, error) {
	ps := compositesig.Composite65
	if len(s.MLDSA) != ps.PublicKeySize()-ed25519Len || len(s.Signature) != ps.SignatureSize() {
		return nil, ErrMalformed
	}
	out := bodyV2(s.Genesis, s.Account, s.Rotations, s.Ed25519, s.MLDSA)
	return append(out, s.Signature...), nil
}

// DecodeV2 parses the fixed layout. A version 1 statement is refused with the update message, and any other length or
// version is refused as well.
func DecodeV2(b []byte) (StatementV2, error) {
	ps := compositesig.Composite65
	mldsaLen := ps.PublicKeySize() - ed25519Len
	v1Len := genesisLen + ed25519Len + mldsaLen + ps.SignatureSize()
	if len(b) == v1Len {
		return StatementV2{}, ErrVersion
	}
	want := headerLenV2 + ed25519Len + mldsaLen + ps.SignatureSize()
	if len(b) != want {
		return StatementV2{}, fmt.Errorf("%w: %d bytes, want %d", ErrMalformed, len(b), want)
	}
	if binary.BigEndian.Uint32(b[:versionLen]) != StatementVersion {
		return StatementV2{}, ErrVersion
	}
	var s StatementV2
	off := versionLen
	copy(s.Genesis[:], b[off:off+genesisLen])
	off += genesisLen
	copy(s.Account[:], b[off:off+accountLen])
	off += accountLen
	s.Rotations = binary.BigEndian.Uint64(b[off : off+counterLen])
	off += counterLen
	copy(s.Ed25519[:], b[off:off+ed25519Len])
	off += ed25519Len
	s.MLDSA = append([]byte(nil), b[off:off+mldsaLen]...)
	off += mldsaLen
	s.Signature = append([]byte(nil), b[off:]...)
	return s, nil
}

// VerifyV2 checks a version 2 statement against the chain's state for the account at one finalized head: the genesis,
// the account, the Ed25519 key in force and the counter must all be the chain's. Then the composite signature must verify
// under both halves. It returns the composite public key.
func VerifyV2(s StatementV2, chain ChainKey, genesis, account [32]byte) ([]byte, error) {
	if s.Genesis != genesis {
		return nil, ErrGenesis
	}
	if s.Account != account {
		return nil, ErrAccount
	}
	if s.Ed25519 != chain.Present {
		return nil, ErrNotChainKey
	}
	if s.Rotations != chain.Rotations {
		return nil, ErrCounter
	}
	pub := make([]byte, 0, ed25519Len+len(s.MLDSA))
	pub = append(pub, s.Ed25519[:]...)
	pub = append(pub, s.MLDSA...)
	body := bodyV2(s.Genesis, s.Account, s.Rotations, s.Ed25519, s.MLDSA)
	if err := compositesig.Verify(pub, ContextV2, body, s.Signature); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return pub, nil
}
