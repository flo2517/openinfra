package gateway

// The gateway's opening on the public port P (ADR-069 Amendment 5, section 3). The gateway
// sends 73 bytes, reads a 32-byte nonce from the Agent, and answers with its transport key's
// signature over the preamble. Nothing else crosses before the Agent accepts the opening.
//
// Opening (little-endian integers):
//
//	kind     u8 = 0x02
//	lease    u64
//	gateway  32   (the gateway's account: a name to look up, never a key to verify with)
//	digest   32   (SHA-256 of the declaration's payload bytes, EncodeDeclarationPayload)
//
// Signed message (concatenated, no separators):
//
//	domain          "openinfra/ingress-preamble/v1" + NUL (30 bytes)
//	genesis         32
//	gateway         32
//	provider        32   (the provider's account: a name, never a key to verify with)
//	lease           u64
//	host_port       u16 length, then ASCII ("literal-IP:port", the address dialled, P)
//	container_port  u16  (C, the port the tenant declared)
//	digest          32
//	nonce           32
//
// The signature is Ed25519 by the gateway's transport key over the message.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// OpeningKind is the first byte of the gateway's opening. The endpoint proof of
	// Amendment 1 is 0x01 on the same port.
	OpeningKind = 0x02
	// OpeningHeadSize is the opening's size in bytes.
	OpeningHeadSize = 1 + 8 + 32 + 32
	// OpeningNonceSize is the nonce the Agent sends after the opening.
	OpeningNonceSize = 32
	// OpeningAccept bounds the whole opening (Amendment 5, section 7: finish within 5 s).
	OpeningAccept = 5 * time.Second

	openingDomain      = "openinfra/ingress-preamble/v1\x00"
	openingHostPortMax = 64
)

// ErrOpening is the one error an opening returns. Its reason is for logs only.
var ErrOpening = errors.New("gateway opening refused")

// DeclarationDigest is the digest the opening names: SHA-256 of the declaration's payload bytes
// in their one encoding. The Agent hashes the payload bytes it opened, as they are.
func DeclarationDigest(d IngressDeclaration) ([32]byte, error) {
	p, err := EncodeDeclarationPayload(d)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(p), nil
}

// OpeningHead returns the 73 bytes the gateway sends first on P.
func OpeningHead(lease uint64, gatewayAccount, digest [32]byte) []byte {
	b := make([]byte, 0, OpeningHeadSize)
	b = append(b, OpeningKind)
	b = binary.LittleEndian.AppendUint64(b, lease)
	b = append(b, gatewayAccount[:]...)
	b = append(b, digest[:]...)
	return b
}

// OpeningMessage returns the message the gateway signs with its transport key.
func OpeningMessage(genesis, gatewayAccount, provider [32]byte, lease uint64, hostPort string, containerPort uint16, digest, nonce [32]byte) ([]byte, error) {
	if len(hostPort) == 0 || len(hostPort) > openingHostPortMax {
		return nil, fmt.Errorf("%w: host_port length %d", ErrOpening, len(hostPort))
	}
	for i := 0; i < len(hostPort); i++ {
		if c := hostPort[i]; c <= ' ' || c >= 0x7f {
			return nil, fmt.Errorf("%w: host_port is not ASCII", ErrOpening)
		}
	}
	if containerPort == 0 {
		return nil, fmt.Errorf("%w: container port is zero", ErrOpening)
	}
	b := make([]byte, 0, len(openingDomain)+32*3+8+2+openingHostPortMax+2+32+32)
	b = append(b, openingDomain...)
	b = append(b, genesis[:]...)
	b = append(b, gatewayAccount[:]...)
	b = append(b, provider[:]...)
	b = binary.LittleEndian.AppendUint64(b, lease)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(hostPort)))
	b = append(b, hostPort...)
	b = binary.LittleEndian.AppendUint16(b, containerPort)
	b = append(b, digest[:]...)
	b = append(b, nonce[:]...)
	return b, nil
}

// performOpening runs the opening on a dialled connection to P: it sends the head, reads the
// Agent's nonce, and answers with the transport key's signature. The deadline covers all three.
func performOpening(conn net.Conn, transportKey ed25519.PrivateKey, gatewayAccount, genesis [32]byte, lease uint64, t Target) error {
	return performOpeningUntil(conn, transportKey, gatewayAccount, genesis, lease, t, time.Now().Add(OpeningAccept))
}

// performOpeningUntil is performOpening with the answer due by until, so a caller can put the
// opening under a budget shared with its other steps
func performOpeningUntil(conn net.Conn, transportKey ed25519.PrivateKey, gatewayAccount, genesis [32]byte, lease uint64, t Target, until time.Time) error {
	if len(transportKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: no transport key", ErrOpening)
	}
	if t.ContainerPort == 0 || t.Digest == ([32]byte{}) {
		return fmt.Errorf("%w: the route names no declaration", ErrOpening)
	}
	if err := conn.SetDeadline(until); err != nil {
		return err
	}
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write(OpeningHead(lease, gatewayAccount, t.Digest)); err != nil {
		return err
	}
	var nonce [OpeningNonceSize]byte
	if _, err := io.ReadFull(conn, nonce[:]); err != nil {
		return err
	}
	msg, err := OpeningMessage(genesis, gatewayAccount, t.Account, lease, t.Endpoint, t.ContainerPort, t.Digest, nonce)
	if err != nil {
		return err
	}
	_, err = conn.Write(ed25519.Sign(transportKey, msg))
	return err
}

// VerifyOpeningSignature is the check the Agent makes on the signature. The gateway package
// uses it in tests; the Agent makes the same check against the transport key in the registry.
func VerifyOpeningSignature(transportPub ed25519.PublicKey, genesis, gatewayAccount, provider [32]byte, lease uint64, hostPort string, containerPort uint16, digest, nonce [32]byte, sig []byte) error {
	msg, err := OpeningMessage(genesis, gatewayAccount, provider, lease, hostPort, containerPort, digest, nonce)
	if err != nil {
		return err
	}
	if len(transportPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(transportPub, msg, sig) {
		return fmt.Errorf("%w: signature", ErrOpening)
	}
	return nil
}
