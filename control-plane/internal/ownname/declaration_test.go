package ownname

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func sampleDeclaration() Declaration {
	var d Declaration
	d.FullName = "shop.example.com"
	for i := range d.Salt {
		d.Salt[i] = 0xab
	}
	d.Lease = 42
	d.Port = 8443
	for i := range d.Genesis {
		d.Genesis[i] = byte(i)
	}
	d.Key = make([]byte, CompositeKeyLen)
	for i := range d.Key {
		d.Key[i] = byte(i % 251)
	}
	for i := range d.Gateway {
		d.Gateway[i] = 0x33
	}
	d.Revision = 7
	d.Expiry = 900000
	d.Signature = make([]byte, SignatureLen)
	for i := range d.Signature {
		d.Signature[i] = byte((i * 7) % 256)
	}
	return d
}

func TestDeclarationRoundTripAndLength(t *testing.T) {
	d := sampleDeclaration()
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if want := DeclarationContextLen + 2 + len(d.FullName) + 32 + 8 + 2 + 32 + CompositeKeyLen + 32 + 8 + 8 + SignatureLen; len(sealed) != want {
		t.Fatalf("sealed length %d, want %d", len(sealed), want)
	}
	back, err := Decode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Encode()
	if !bytes.Equal(again, sealed) || back.FullName != d.FullName || back.Lease != d.Lease || back.Port != d.Port || back.Revision != d.Revision || back.Expiry != d.Expiry {
		t.Fatal("decode does not invert encode")
	}
}

func TestDeclarationRefusesEveryOtherEncoding(t *testing.T) {
	d := sampleDeclaration()
	sealed, _ := d.Encode()
	cases := map[string][]byte{
		"trailing byte":    append(append([]byte(nil), sealed...), 0),
		"one byte short":   sealed[:len(sealed)-1],
		"wrong context":    append([]byte("openinfra/declaration/v1"), sealed[DeclarationContextLen:]...),
		"upper-case name":  bytes.Replace(append([]byte(nil), sealed...), []byte("shop.example"), []byte("Shop.example"), 1),
		"empty":            nil,
		"name length lies": append(append([]byte(nil), sealed[:DeclarationContextLen]...), 0xff, 0xff),
	}
	for name, p := range cases {
		if _, err := Decode(p); err == nil {
			t.Errorf("%s: decoded, want refused", name)
		}
	}
	bad := d
	bad.Key = bad.Key[:100]
	if _, err := bad.Encode(); err == nil {
		t.Error("a short key was encoded")
	}
	bad = d
	bad.Signature = bad.Signature[:10]
	if _, err := bad.Encode(); err == nil {
		t.Error("a short signature was encoded")
	}
}

func TestDeclarationVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/declaration_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SignedSHA256 string `json:"signed_sha256"`
		SealedLen    int    `json:"sealed_len"`
		HHex         string `json:"h_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d := sampleDeclaration()
	signed, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(signed)
	if hex.EncodeToString(sum[:]) != v.SignedSHA256 {
		t.Fatalf("signed bytes hash %x, want %s", sum, v.SignedSHA256)
	}
	sealed, _ := d.Encode()
	if len(sealed) != v.SealedLen {
		t.Fatalf("sealed length %d, want %d", len(sealed), v.SealedLen)
	}
	h, err := d.RecordHashOf(d.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(h[:]) != v.HHex {
		t.Fatalf("h %x, want %s", h, v.HHex)
	}
}

// The composite signature is made under DeclarationContext, the same 24 bytes as
// field 1. A signature under any other context is refused (ADR-069 section 8).
func TestDeclarationSignatureUsesTheDeclarationContext(t *testing.T) {
	priv, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	d := sampleDeclaration()
	d.Key = priv.PublicKey()
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(msg, []byte(DeclarationContext)) {
		t.Fatal("field 1 is not the declaration context")
	}
	sig, err := priv.Sign(DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	d.Signature = sig
	if err := d.Verify(); err != nil {
		t.Fatalf("a signature under the declaration context was refused: %v", err)
	}
	other, err := priv.Sign("openinfra/gateway-ingress/v1", msg)
	if err != nil {
		t.Fatal(err)
	}
	d.Signature = other
	if err := d.Verify(); err == nil {
		t.Fatal("a signature under another context was accepted")
	}
}
