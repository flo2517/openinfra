// Package challengeframe is the wire form of an endpoint-ownership challenge (ADR-069
// challenge framing, Proposed amendment). A gateway sends one frame to a provider's public port; the relay
// recognises it by its first byte, checks the gateway's signature, and passes it to the Agent,
// which answers only if it runs the lease and the host:port is declared for it.
//
// Frame layout (integers big-endian):
//
//	kind            1   Kind (0x01); an opening starts with 0x02 and never with this byte
//	gateway account 32  the registered gateway that signs
//	expires         8   unix seconds; the signature is refused after this, and an expiry more
//	                    than MaxLifetime away is refused too
//	message length  2   FixedLen .. MaxMessageLen
//	message         n   the challenge: nonce, genesis, provider account, lease, finalized block,
//	                    block hash, host:port (see ParseMessage)
//	signature       64  Ed25519 by the gateway's transport key over AuthMessage
package challengeframe

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Kind is the first byte of a challenge. Openings use 0x02; the two never share a value.
const Kind byte = 0x01

// AuthDomain tags the gateway's signature over a challenge. It differs from the opening's domain
// (openinfra/ingress-preamble/v1), so one signature can never be read as the other.
const AuthDomain = "openinfra/gateway-challenge-auth/v2\x00"

// FixedLen is the message's fixed part: nonce 32, genesis 32, provider account 32, lease 8,
// finalized block 8, block hash 32, host:port length 2.
const FixedLen = 146

// MaxAddressLen is the longest host:port a challenge may name (the relay's MaxHostPort).
const MaxAddressLen = 64

// MaxMessageLen is the longest message: the fixed part and a full host:port.
const MaxMessageLen = FixedLen + MaxAddressLen

// MaxLifetime bounds how far ahead a challenge's expiry may be. A challenge is short-lived, so a
// captured frame is worth little after it.
const MaxLifetime = 60 * time.Second

// SignLifetime is how far ahead the gateway sets a challenge's expiry (CF1). It is half of
// MaxLifetime, so a provider clock that runs behind the gateway's by seconds still accepts it.
const SignLifetime = 30 * time.Second

// SignatureSize is the Ed25519 signature length.
const SignatureSize = ed25519.SignatureSize

// ErrMalformed reports a frame or message that does not have the fixed layout.
var ErrMalformed = errors.New("challengeframe: malformed frame")

// Frame is one challenge as it travels.
type Frame struct {
	GatewayAccount [32]byte
	Expires        uint64
	Message        []byte
	Signature      []byte
}

// AuthMessage is what the gateway signs: the domain, the gateway's account, its transport public
// key, the expiry and the whole challenge message. The key is in the signed bytes, so the
// signature names the key it was checked against.
func AuthMessage(gatewayAccount [32]byte, transportKey []byte, expires uint64, msg []byte) []byte {
	var b bytes.Buffer
	b.WriteString(AuthDomain)
	b.Write(gatewayAccount[:])
	b.Write(transportKey)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], expires)
	b.Write(u[:])
	b.Write(msg)
	return b.Bytes()
}

// Encode returns the frame's bytes, kind byte first.
func Encode(f Frame) ([]byte, error) {
	if len(f.Message) < FixedLen || len(f.Message) > MaxMessageLen || len(f.Signature) != SignatureSize {
		return nil, ErrMalformed
	}
	var b bytes.Buffer
	b.WriteByte(Kind)
	b.Write(f.GatewayAccount[:])
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], f.Expires)
	b.Write(u[:])
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(f.Message)))
	b.Write(l[:])
	b.Write(f.Message)
	b.Write(f.Signature)
	return b.Bytes(), nil
}

// ReadAfterKind reads the rest of a frame; the caller has read the kind byte. The message length is
// checked against its bounds before anything is allocated.
func ReadAfterKind(r io.Reader) (Frame, error) {
	var f Frame
	var hdr [32 + 8 + 2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return f, err
	}
	copy(f.GatewayAccount[:], hdr[:32])
	f.Expires = binary.BigEndian.Uint64(hdr[32:40])
	n := int(binary.BigEndian.Uint16(hdr[40:42]))
	if n < FixedLen || n > MaxMessageLen {
		return f, ErrMalformed
	}
	f.Message = make([]byte, n)
	if _, err := io.ReadFull(r, f.Message); err != nil {
		return f, err
	}
	f.Signature = make([]byte, SignatureSize)
	if _, err := io.ReadFull(r, f.Signature); err != nil {
		return f, err
	}
	return f, nil
}

// Fields are a challenge message's parts.
type Fields struct {
	Nonce     [32]byte
	Genesis   [32]byte
	Account   [32]byte
	Lease     uint64
	Block     uint64
	BlockHash [32]byte
	Address   string
}

// ParseMessage reads a challenge message. Its length must be exactly FixedLen plus the host:port
// length it declares.
func ParseMessage(msg []byte) (Fields, error) {
	var f Fields
	if len(msg) < FixedLen {
		return f, ErrMalformed
	}
	n := int(binary.BigEndian.Uint16(msg[144:146]))
	if n == 0 || n > MaxAddressLen || len(msg) != FixedLen+n {
		return f, ErrMalformed
	}
	copy(f.Nonce[:], msg[0:32])
	copy(f.Genesis[:], msg[32:64])
	copy(f.Account[:], msg[64:96])
	f.Lease = binary.BigEndian.Uint64(msg[96:104])
	f.Block = binary.BigEndian.Uint64(msg[104:112])
	copy(f.BlockHash[:], msg[112:144])
	f.Address = string(msg[146:])
	return f, nil
}

// Validate reports whether an expiry is acceptable at now: not past, and not further than
// MaxLifetime away.
func Validate(expires uint64, now time.Time) error {
	if expires < uint64(now.Unix()) {
		return fmt.Errorf("%w: expired", ErrMalformed)
	}
	if expires > uint64(now.Add(MaxLifetime).Unix()) {
		return fmt.Errorf("%w: expiry is more than %v away", ErrMalformed, MaxLifetime)
	}
	return nil
}
