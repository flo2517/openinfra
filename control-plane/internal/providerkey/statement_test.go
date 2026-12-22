package providerkey

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func newKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return k
}

func TestStatementVerifiesAndYieldsTheCompositeKey(t *testing.T) {
	k := newKey(t)
	genesis := [32]byte{1, 2, 3}
	s, err := Sign(k, genesis)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub, err := Verify(s, s.Ed25519, genesis)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !bytes.Equal(pub, k.PublicKey()) {
		t.Fatal("verified key is not the signing composite key")
	}
}

func TestStatementRoundTripsThroughTheFixedLayout(t *testing.T) {
	k := newKey(t)
	genesis := [32]byte{9}
	s, _ := Sign(k, genesis)
	b, err := Encode(s)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Genesis != s.Genesis || got.Ed25519 != s.Ed25519 ||
		!bytes.Equal(got.MLDSA, s.MLDSA) || !bytes.Equal(got.Signature, s.Signature) {
		t.Fatal("round trip changed the statement")
	}
	if _, err := Decode(b[:len(b)-1]); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short statement err = %v, want ErrMalformed", err)
	}
}

func TestStatementRefusesAnotherChainAndAnotherKey(t *testing.T) {
	k := newKey(t)
	genesis := [32]byte{1}
	s, _ := Sign(k, genesis)
	if _, err := Verify(s, s.Ed25519, [32]byte{2}); !errors.Is(err, ErrGenesis) {
		t.Fatalf("other genesis err = %v, want ErrGenesis", err)
	}
	other := [32]byte{7}
	if _, err := Verify(s, other, genesis); !errors.Is(err, ErrNotChainKey) {
		t.Fatalf("other chain key err = %v, want ErrNotChainKey", err)
	}
}

// Both halves are covered: changing the ML-DSA key, or the signature, fails.
func TestStatementRefusesATamperedHalf(t *testing.T) {
	k := newKey(t)
	genesis := [32]byte{1}
	s, _ := Sign(k, genesis)

	tampered := s
	tampered.MLDSA = append([]byte(nil), s.MLDSA...)
	tampered.MLDSA[0] ^= 1
	if _, err := Verify(tampered, s.Ed25519, genesis); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered ML-DSA err = %v, want ErrSignature", err)
	}

	forged := s
	forged.Signature = append([]byte(nil), s.Signature...)
	forged.Signature[len(forged.Signature)-1] ^= 1
	if _, err := Verify(forged, s.Ed25519, genesis); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered signature err = %v, want ErrSignature", err)
	}
}

func TestPinIsSetOnFirstUseAndRefusesAChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider.pin")
	first := newKey(t).PublicKey()
	second := newKey(t).PublicKey()

	if err := CheckPin(path, first, false); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := CheckPin(path, first, false); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := CheckPin(path, second, false); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("changed key err = %v, want ErrPinChanged", err)
	}
	if err := CheckPin(path, second, true); err != nil {
		t.Fatalf("accepted change: %v", err)
	}
	if err := CheckPin(path, second, false); err != nil {
		t.Fatalf("after accepting, the new key is pinned: %v", err)
	}
}
