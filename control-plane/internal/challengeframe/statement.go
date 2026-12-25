package challengeframe

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
)

// StatementKind is the first byte of a statement request on the probe connection (ADR-069,
// statement-wire.md). It differs from Kind (0x01, challenge) and the opening (0x02).
const StatementKind byte = 0x03

// StatementAuthDomain tags the gateway's signature over a statement request. It is not the
// challenge's domain, so a challenge signature cannot be used as a statement request.
const StatementAuthDomain = "openinfra/gateway-statement-auth/v1\x00"

// StatementRequestLen is the fixed size of a request: kind, gateway account, lease, expires, signature.
const StatementRequestLen = 1 + 32 + 8 + 8 + SignatureSize

// StatementLen is the only statement size a gateway accepts: version 4, genesis 32, account 32,
// counter 8, Ed25519 public key 32, ML-DSA-65 public key 1952, signature 3373 (providerkey.EncodeV2,
// Composite65). A version 1 statement has another length and is refused.
const StatementLen = 4 + 32 + 32 + 8 + 32 + 1952 + 3373

// StatementMaxLifetime bounds how far ahead a statement request may expire, as for challenges.
const StatementMaxLifetime = MaxLifetime

// StatementRequest is a gateway's request for the statement of the provider running a lease.
type StatementRequest struct {
	GatewayAccount [32]byte
	Lease          uint64
	Expires        uint64
	Signature      []byte
}

// StatementAuthMessage is what the gateway signs: the domain, its account, the expiry and the lease.
func StatementAuthMessage(gatewayAccount [32]byte, expires, lease uint64) []byte {
	var b bytes.Buffer
	b.WriteString(StatementAuthDomain)
	b.Write(gatewayAccount[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], expires)
	b.Write(n[:])
	binary.BigEndian.PutUint64(n[:], lease)
	b.Write(n[:])
	return b.Bytes()
}

// EncodeStatementRequest returns the fixed-size request.
func EncodeStatementRequest(r StatementRequest) ([]byte, error) {
	if len(r.Signature) != SignatureSize {
		return nil, ErrMalformed
	}
	out := make([]byte, 0, StatementRequestLen)
	out = append(out, StatementKind)
	out = append(out, r.GatewayAccount[:]...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], r.Lease)
	out = append(out, n[:]...)
	binary.BigEndian.PutUint64(n[:], r.Expires)
	out = append(out, n[:]...)
	return append(out, r.Signature...), nil
}

// ReadStatementRequestAfterKind reads the rest of a request; the caller has read the kind byte.
func ReadStatementRequestAfterKind(rd io.Reader) (StatementRequest, error) {
	var r StatementRequest
	rest := make([]byte, StatementRequestLen-1)
	if _, err := io.ReadFull(rd, rest); err != nil {
		return r, err
	}
	copy(r.GatewayAccount[:], rest[0:32])
	r.Lease = binary.BigEndian.Uint64(rest[32:40])
	r.Expires = binary.BigEndian.Uint64(rest[40:48])
	r.Signature = append([]byte(nil), rest[48:]...)
	return r, nil
}

// VerifyStatementRequest checks the gateway's signature with its registry transport key.
func VerifyStatementRequest(transportKey []byte, r StatementRequest) bool {
	if len(transportKey) != ed25519.PublicKeySize || len(r.Signature) != SignatureSize {
		return false
	}
	return ed25519.Verify(transportKey, StatementAuthMessage(r.GatewayAccount, r.Expires, r.Lease), r.Signature)
}

// ErrStatementMalformed is returned for a reply that is neither refused nor StatementLen bytes.
var ErrStatementMalformed = errors.New("challengeframe: statement reply has an unexpected length")

// EncodeStatementReply is u16 BE length then the statement. A nil statement is a refusal (length 0).
func EncodeStatementReply(statement []byte) ([]byte, error) {
	if statement == nil {
		return []byte{0, 0}, nil
	}
	if len(statement) != StatementLen {
		return nil, ErrStatementMalformed
	}
	out := make([]byte, 2, 2+len(statement))
	binary.BigEndian.PutUint16(out, uint16(len(statement)))
	return append(out, statement...), nil
}

// ReadStatementReply reads a reply. It returns nil for a refusal and refuses any other length.
func ReadStatementReply(rd io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(rd, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, nil
	}
	if n != StatementLen {
		return nil, ErrStatementMalformed
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(rd, out); err != nil {
		return nil, err
	}
	return out, nil
}
