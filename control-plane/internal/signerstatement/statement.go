// Package signerstatement is the provider's signed statement that it enforces image signers
// (ADR-052 amendment 2, stage 2). The Agent publishes it to the validators' mailboxes while the
// setting is on. A tenant reads it before payment and checks it under the key registered on chain.
//
// Fixed layout, the same as the Agent's (provider-agent/crates/agent-core/src/signer_statement.rs):
// genesis (32) | account (32) | composite public key (1984) | policy version (4, little endian) |
// issued (8) | expires (8) | enforces (1, 0 or 1) | composite signature (Ed25519 + ML-DSA-65). The
// signed message is the first seven fields, under its own context. The composite key is carried, and
// its Ed25519 half must be the key registered on chain for the account, as in the provider key statement.
package signerstatement

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/openinfra/network/internal/compositesig"
)

// Context is the composite signature context of a signer statement.
const Context = "openinfra/image-signer-statement/v1"

// PolicyVersion is the policy version this build supports (ADR-052 amendment 2).
const PolicyVersion uint32 = 1

// MaxLifetimeSecs is the longest life a statement may have.
const MaxLifetimeSecs uint64 = 3600

const (
	genesisLen = 32
	accountLen = 32
	ed25519Len = 32
	// compositeLen is the composite public key length, Composite65 (Ed25519 then ML-DSA-65).
	compositeLen = 32 + 1952
	bodyLen      = genesisLen + accountLen + compositeLen + 4 + 8 + 8 + 1
)

// SignatureSize is the composite signature size, Composite65.
var SignatureSize = compositesig.Composite65.SignatureSize()

// MaxBytes is the most a statement can be: its fixed body and its signature.
var MaxBytes = bodyLen + SignatureSize

var (
	ErrLength   = errors.New("signer statement: the bytes are not the statement's size")
	ErrBinding  = errors.New("signer statement: it is for another chain or account")
	ErrVersion  = errors.New("signer statement: it is for another policy version")
	ErrLifetime = errors.New("signer statement: its lifetime is not forward or is over an hour")
	ErrExpired  = errors.New("signer statement: it is not valid at this time")
	ErrSig      = errors.New("signer statement: its signature does not verify under the carried key")
	ErrKey      = errors.New("signer statement: its composite key is not the key registered for this account")
)

// Statement is the fields of a signer statement once its signature is checked.
type Statement struct {
	Genesis       [genesisLen]byte
	Account       [accountLen]byte
	PolicyVersion uint32
	Issued        uint64
	Expires       uint64
	Enforces      bool
}

// Verify checks wire for the account whose registered Ed25519 key is registeredEd25519, on the chain with
// genesis, at time now. The carried composite key must have that Ed25519 half, and the signature must verify
// under it. Every failure means "does not enforce" to a caller.
func Verify(registeredEd25519 []byte, genesis [genesisLen]byte, account [accountLen]byte, now uint64, wire []byte) (Statement, error) {
	if len(wire) != MaxBytes {
		return Statement{}, ErrLength
	}
	signed, signature := wire[:bodyLen], wire[bodyLen:]
	composite := signed[genesisLen+accountLen : genesisLen+accountLen+compositeLen]
	if len(registeredEd25519) != ed25519Len || !bytes.Equal(composite[:ed25519Len], registeredEd25519) {
		return Statement{}, ErrKey
	}
	if err := compositesig.Verify(composite, Context, signed, signature); err != nil {
		return Statement{}, ErrSig
	}
	s := parse(signed)
	if s.Genesis != genesis || s.Account != account {
		return Statement{}, ErrBinding
	}
	if s.PolicyVersion != PolicyVersion {
		return Statement{}, ErrVersion
	}
	if s.Expires <= s.Issued || s.Expires-s.Issued > MaxLifetimeSecs {
		return Statement{}, ErrLifetime
	}
	if now < s.Issued || now >= s.Expires {
		return Statement{}, ErrExpired
	}
	return s, nil
}

// Encode returns the signed wire bytes of s, signed by key under Context. The key must be Composite65.
func Encode(key *compositesig.PrivateKey, s Statement) ([]byte, error) {
	if key.ParamSet() != compositesig.Composite65 {
		return nil, errors.New("signer statement: the key is not Composite65")
	}
	if s.Expires <= s.Issued || s.Expires-s.Issued > MaxLifetimeSecs {
		return nil, ErrLifetime
	}
	body := make([]byte, bodyLen)
	copy(body, s.Genesis[:])
	copy(body[genesisLen:], s.Account[:])
	copy(body[genesisLen+accountLen:], key.PublicKey())
	at := genesisLen + accountLen + compositeLen
	binary.LittleEndian.PutUint32(body[at:], s.PolicyVersion)
	binary.LittleEndian.PutUint64(body[at+4:], s.Issued)
	binary.LittleEndian.PutUint64(body[at+12:], s.Expires)
	if s.Enforces {
		body[bodyLen-1] = 1
	}
	sig, err := key.Sign(Context, body)
	if err != nil {
		return nil, err
	}
	return append(body, sig...), nil
}

func parse(b []byte) Statement {
	var s Statement
	copy(s.Genesis[:], b[:genesisLen])
	copy(s.Account[:], b[genesisLen:genesisLen+accountLen])
	at := genesisLen + accountLen + compositeLen
	s.PolicyVersion = binary.LittleEndian.Uint32(b[at:])
	s.Issued = binary.LittleEndian.Uint64(b[at+4:])
	s.Expires = binary.LittleEndian.Uint64(b[at+12:])
	s.Enforces = b[bodyLen-1] == 1
	return s
}
