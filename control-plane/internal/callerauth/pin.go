package callerauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/openinfra/network/internal/pki"
	"google.golang.org/grpc/credentials"
)

// PinnedCredentials returns gRPC transport credentials for ADR-067 §1: the
// caller accepts only an Agent whose TLS certificate carries the pinned
// Ed25519 key (the provider key registered on chain). No CA is consulted; the
// pin replaces it. The certificate must also be inside its validity period at
// the time `now` returns. Any other key, an expired certificate, or a plaintext
// endpoint fails the handshake.
func PinnedCredentials(pinned ed25519.PublicKey, now func() time.Time) (credentials.TransportCredentials, error) {
	cfg, err := PinnedTLSConfig(pinned, now)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(cfg), nil
}

// PinnedTLSConfig is the TLS configuration behind PinnedCredentials. It is
// exported so tests dial with the same configuration the client uses.
func PinnedTLSConfig(pinned ed25519.PublicKey, now func() time.Time) (*tls.Config, error) {
	if len(pinned) != ed25519.PublicKeySize {
		return nil, errors.New("callerauth: the pinned key must be 32 bytes")
	}
	if now == nil {
		now = time.Now
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
		// The CA check is replaced by the pin in VerifyPeerCertificate below.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifyPin(raw, pinned, now())
		},
	}, nil
}

func verifyPin(raw [][]byte, pinned ed25519.PublicKey, at time.Time) error {
	if len(raw) == 0 {
		return errors.New("callerauth: the Agent sent no certificate")
	}
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return errors.New("callerauth: the Agent's certificate does not parse")
	}
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(key, pinned) {
		return errors.New("callerauth: the Agent's key is not the pinned key")
	}
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return errors.New("callerauth: the Agent's certificate is outside its validity period")
	}
	return nil
}
