package tenantsnapshot

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func newTenant(t *testing.T) (*compositesig.PrivateKey, [32]byte) {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return k, k.ShortID()
}

func TestManifestSignVerifyRoundTrip(t *testing.T) {
	k, id := newTenant(t)
	genesis, snap := [32]byte{1}, [32]byte{2}
	man := []byte("manifest bytes v1")
	sig, err := SignManifest(k, genesis, snap, man)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(id, k.PublicKey(), genesis, snap, man, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestManifestRefusesEveryContextChange(t *testing.T) {
	k, id := newTenant(t)
	genesis, snap := [32]byte{1}, [32]byte{2}
	man := []byte("manifest bytes v1")
	sig, _ := SignManifest(k, genesis, snap, man)
	pub := k.PublicKey()

	cases := map[string]func() error{
		"other genesis": func() error {
			return VerifyManifest(id, pub, [32]byte{9}, snap, man, sig)
		},
		"other snapshot id": func() error {
			return VerifyManifest(id, pub, genesis, [32]byte{9}, man, sig)
		},
		"edited manifest": func() error {
			return VerifyManifest(id, pub, genesis, snap, []byte("manifest bytes v2"), sig)
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrManifestSig) {
			t.Fatalf("%s: want ErrManifestSig, got %v", name, err)
		}
	}
}

func TestManifestRefusesWrongKeyID(t *testing.T) {
	k, _ := newTenant(t)
	_, otherID := newTenant(t)
	genesis, snap := [32]byte{1}, [32]byte{2}
	man := []byte("m")
	sig, _ := SignManifest(k, genesis, snap, man)
	if err := VerifyManifest(otherID, k.PublicKey(), genesis, snap, man, sig); !errors.Is(err, ErrKeyID) {
		t.Fatalf("want ErrKeyID, got %v", err)
	}
}

// ADR-057 §3.3: a signature is valid only if both components verify. A
// stripped Ed25519-only signature must be refused.
func TestManifestRefusesEd25519OnlySignature(t *testing.T) {
	k, id := newTenant(t)
	genesis, snap := [32]byte{1}, [32]byte{2}
	man := []byte("m")
	sig, _ := SignManifest(k, genesis, snap, man)
	if err := VerifyManifest(id, k.PublicKey(), genesis, snap, man, sig[:64]); err == nil {
		t.Fatal("Ed25519-only signature accepted")
	}
}

// Amendment 1 §D: only Composite65 is accepted for a snapshot manifest.
func TestManifestRefusesOtherParameterSet(t *testing.T) {
	k, err := compositesig.GenerateKey(compositesig.Composite87)
	if err != nil {
		t.Fatal(err)
	}
	genesis, snap := [32]byte{1}, [32]byte{2}
	man := []byte("m")
	sig, err := SignManifest(k, genesis, snap, man)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(k.ShortID(), k.PublicKey(), genesis, snap, man, sig); !errors.Is(err, ErrManifestSig) {
		t.Fatalf("Composite87: want ErrManifestSig, got %v", err)
	}
}

// Amendment 1 §E: pinned signed message.
func TestSignedMessageVector(t *testing.T) {
	msg := SignedMessage(filled(0x44), filled(0x22), []byte("manifest"))
	got := hex.EncodeToString(msg[:])
	t.Logf("VECTOR signed message = %s", got)
	const want = "4e6bb50448327b769e71f6f97ddef8d01910c900c31e34e6a811111b65aaf778"
	if got != want {
		t.Errorf("signed message %s, want %s", got, want)
	}
}

func filled(b byte) [32]byte {
	var a [32]byte
	for i := range a {
		a[i] = b
	}
	return a
}
