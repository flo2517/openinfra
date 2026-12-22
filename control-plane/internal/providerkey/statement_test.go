package providerkey

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	genesis := [32]byte{1}
	provider := []byte{2, 2, 2}

	if err := CheckPin(path, genesis, provider, first, false); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if err := CheckPin(path, genesis, provider, first, false); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := CheckPin(path, genesis, provider, second, false); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("changed key err = %v, want ErrPinChanged", err)
	}
	if err := CheckPin(path, genesis, provider, second, true); err != nil {
		t.Fatalf("accepted change: %v", err)
	}
	if err := CheckPin(path, genesis, provider, second, false); err != nil {
		t.Fatalf("after accepting, the new key is pinned: %v", err)
	}
}

// One file holds several providers and chains: another provider's first read never
// looks like a change of this provider's key.
func TestPinIsKeyedByGenesisAndProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider.pin")
	a := newKey(t).PublicKey()
	b := newKey(t).PublicKey()
	genesis := [32]byte{1}
	if err := CheckPin(path, genesis, []byte{1}, a, false); err != nil {
		t.Fatal(err)
	}
	if err := CheckPin(path, genesis, []byte{9}, b, false); err != nil {
		t.Fatalf("another provider is pinned separately, not refused: %v", err)
	}
	if err := CheckPin(path, [32]byte{7}, []byte{1}, b, false); err != nil {
		t.Fatalf("the same provider on another chain is pinned separately: %v", err)
	}
	if err := CheckPin(path, genesis, []byte{1}, a, false); err != nil {
		t.Fatalf("the first provider's pin is still there: %v", err)
	}
}

// The old single-key file does not say which provider it is for. It is migrated only
// when its key is the verified one, and refused otherwise with a clear message.
func TestOldSingleKeyPinIsMigratedOnlyForItsKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider.pin")
	old := newKey(t).PublicKey()
	blob, _ := json.Marshal(map[string]string{"composite_public_key_hex": hex.EncodeToString(old)})
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	genesis := [32]byte{1}
	other := newKey(t).PublicKey()
	err := CheckPin(path, genesis, []byte{1}, other, false)
	if !errors.Is(err, ErrOldPinFormat) {
		t.Fatalf("a different key must be refused with the old-format message, got %v", err)
	}
	if err := CheckPin(path, genesis, []byte{1}, old, false); err != nil {
		t.Fatalf("the verified key migrates: %v", err)
	}
	if err := CheckPin(path, genesis, []byte{1}, old, false); err != nil {
		t.Fatalf("after migration the pin holds: %v", err)
	}
}

// A pin written by the previous format (version 1, the provider field's old name) is
// refused with the version message, not read with a missing field.
func TestPinVersionOneIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider.pin")
	old := `{"version":1,"pins":[{"genesis_hex":"00","provider_ed25519_hex":"00","composite_public_key_hex":"00"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPin(path, [32]byte{}, []byte{0}, []byte{1}, false); err == nil || !strings.Contains(err.Error(), "version 1") {
		t.Fatalf("a version 1 pin must be refused with the version message: %v", err)
	}
}
