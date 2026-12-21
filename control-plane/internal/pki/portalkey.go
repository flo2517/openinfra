package pki

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// PortalKey returns the value a Provider Agent pins in
// control_plane.portal_keys (ADR-027 Amendment 1): the hex of the raw Ed25519
// public key of this Portal's Agent client certificate
// (AGENT_CLIENT_TLS_CERT_FILE). Only the first certificate of the PEM, the
// leaf, is read. The value is public.
func PortalKey(certificatePEM []byte) (string, error) {
	block, _ := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("pki: no certificate PEM block found")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("pki: parse certificate: %w", err)
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", ErrNotEd25519Key
	}
	return hex.EncodeToString(publicKey), nil
}
