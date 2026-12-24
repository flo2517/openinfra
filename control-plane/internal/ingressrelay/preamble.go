// Package ingressrelay is the relay of ADR-069 Amendment 5: a process of its own that
// accepts a gateway's opening on the published port P and, when the signed opening checks,
// passes the bytes to the tenant's container. It holds no provider key and no Docker access.
// The Agent gives it a table over a local socket (see agent.go).
package ingressrelay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"github.com/openinfra/network/internal/challengeframe"
)

// Domain is the signed message's domain tag (Amendment 5, section 3): 30 bytes with the NUL.
const Domain = "openinfra/ingress-preamble/v1\x00"

// OpeningKind is the first byte of a gateway's opening (Amendment 5, section 3).
const OpeningKind = 0x02

// ProofKind is the first byte of an endpoint-ownership challenge (ADR-069 challenge framing, Proposed amendment). The relay
// answers it through the Agent; see challengeframe for the frame.
const ProofKind = challengeframe.Kind

// OpeningSize is the opening's fixed length: kind, lease, gateway account id, declaration digest.
const OpeningSize = 1 + 8 + 32 + 32

// NonceSize is the length of the nonce the relay chooses for each opening.
const NonceSize = 32

// MaxHostPort is the longest host_port the message holds (Amendment 5, section 3).
const MaxHostPort = 64

var ErrMalformed = errors.New("ingressrelay: malformed opening")

// Opening is the parsed first message of a gateway.
type Opening struct {
	Lease   uint64
	Gateway [32]byte
	Digest  [32]byte
}

// ParseOpening reads the fixed-size opening. The first byte must be OpeningKind.
func ParseOpening(b []byte) (Opening, error) {
	var o Opening
	if len(b) != OpeningSize || b[0] != OpeningKind {
		return o, ErrMalformed
	}
	o.Lease = binary.LittleEndian.Uint64(b[1:9])
	copy(o.Gateway[:], b[9:41])
	copy(o.Digest[:], b[41:73])
	return o, nil
}

// Message is the byte string the gateway signs with its transport key: the domain, the genesis,
// the gateway and provider account ids, the lease, host_port (the published address, which is P),
// the container port C, the declaration digest and the relay's nonce. Integers are little-endian.
func Message(genesis, gateway, provider [32]byte, lease uint64, hostPort string, containerPort uint16, digest, nonce [32]byte) ([]byte, error) {
	if len(hostPort) == 0 || len(hostPort) > MaxHostPort {
		return nil, ErrMalformed
	}
	var b bytes.Buffer
	b.WriteString(Domain)
	b.Write(genesis[:])
	b.Write(gateway[:])
	b.Write(provider[:])
	var u8 [8]byte
	binary.LittleEndian.PutUint64(u8[:], lease)
	b.Write(u8[:])
	var u2 [2]byte
	binary.LittleEndian.PutUint16(u2[:], uint16(len(hostPort)))
	b.Write(u2[:])
	b.WriteString(hostPort)
	binary.LittleEndian.PutUint16(u2[:], containerPort)
	b.Write(u2[:])
	b.Write(digest[:])
	b.Write(nonce[:])
	return b.Bytes(), nil
}

// VerifyGateway checks the gateway's signature over the message. The key is the transport key
// the table holds, read from the registry at the Agent's finalized head (never from the message).
func VerifyGateway(transportKey ed25519.PublicKey, msg, sig []byte) bool {
	return len(transportKey) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(transportKey, msg, sig)
}
