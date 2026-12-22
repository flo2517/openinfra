package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
)

func selfSignedPEM(t *testing.T, public, private any) []byte {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPortalKeyIsTheLeafPublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(selfSignedPEM(t, public, private), selfSignedPEM(t, other, otherPrivate)...)

	got, err := PortalKey(chain)
	if err != nil {
		t.Fatal(err)
	}
	if want := hex.EncodeToString(public); got != want {
		t.Fatalf("PortalKey = %s, want %s", got, want)
	}
}

func TestPortalKeyRefusesOtherInput(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PortalKey(selfSignedPEM(t, &rsaKey.PublicKey, rsaKey)); !errors.Is(err, ErrNotEd25519Key) {
		t.Fatalf("RSA certificate: err = %v, want ErrNotEd25519Key", err)
	}
	for name, input := range map[string][]byte{
		"empty":   nil,
		"not PEM": []byte("hello"),
		"key PEM": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
	} {
		if _, err := PortalKey(input); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
