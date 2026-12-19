package frontendrelease

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func compositeFixture(t *testing.T) (*compositesig.PrivateKey, ed25519.PublicKey, Manifest, Manifest) {
	t.Helper()
	key, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(key.PublicKey()[:ed25519.PublicKeySize])
	unsigned := testManifest(t)
	both, err := SignAndFinalizeComposite(key, unsigned)
	if err != nil {
		t.Fatalf("SignAndFinalizeComposite: %v", err)
	}
	legacy, err := Sign(ed25519.NewKeyFromSeed(key.Seed()[:ed25519.SeedSize]), unsigned)
	if err != nil {
		t.Fatal(err)
	}
	return key, pub, both, legacy
}

func TestCompositeContextIsPinned(t *testing.T) {
	if CompositeContext != "openinfra/frontendrelease/v1" {
		t.Fatalf("CompositeContext = %q", CompositeContext)
	}
}

func TestVerifyWithCompositeAcceptsBothSignatures(t *testing.T) {
	key, pub, both, _ := compositeFixture(t)
	if both.CompositeSignature == "" {
		t.Fatal("no composite signature was added")
	}
	if err := VerifyWith(pub, key.PublicKey(), both); err != nil {
		t.Fatalf("VerifyWith: %v", err)
	}
	// The plain Ed25519 verifier still accepts the dual-signed manifest, so
	// readers that do not know the composite key are unaffected.
	if err := Verify(pub, both); err != nil {
		t.Fatalf("Verify of a dual-signed manifest: %v", err)
	}
}

func TestCompositeSignatureIsOutsideTheContentHash(t *testing.T) {
	_, _, both, legacy := compositeFixture(t)
	if both.ManifestSHA256 != legacy.ManifestSHA256 || both.ReleaseID != legacy.ReleaseID {
		t.Fatal("adding the composite signature changed manifest_sha256 / release_id")
	}
}

func TestVerifyWithCompositeRefusesAStrippedCompositeSignature(t *testing.T) {
	key, pub, _, legacy := compositeFixture(t)
	if err := VerifyWith(pub, key.PublicKey(), legacy); !errors.Is(err, ErrInvalidCompositeSignature) {
		t.Fatalf("legacy manifest against a configured composite key = %v, want ErrInvalidCompositeSignature", err)
	}
}

func TestVerifyWithoutCompositeKeyIgnoresTheCompositeSignature(t *testing.T) {
	_, pub, both, legacy := compositeFixture(t)
	if err := VerifyWith(pub, nil, legacy); err != nil {
		t.Fatalf("legacy manifest, no composite key: %v", err)
	}
	both.CompositeSignature = "zz-not-even-hex"
	if err := VerifyWith(pub, nil, both); err != nil {
		t.Fatalf("garbage composite signature must be ignored when no composite key is configured: %v", err)
	}
}

func TestVerifyWithCompositeRefusesTamperedAndWrongKeyAndWrongContext(t *testing.T) {
	key, pub, both, _ := compositeFixture(t)

	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	// A composite key with a different Ed25519 half is refused even though its
	// own signature would be well formed.
	if err := VerifyWith(pub, other.PublicKey(), both); !errors.Is(err, ErrInvalidCompositeSignature) {
		t.Fatalf("composite key on another Ed25519 key = %v", err)
	}

	// A flipped bit in the composite signature.
	raw, _ := hex.DecodeString(both.CompositeSignature)
	raw[len(raw)-1] ^= 1
	bad := both
	bad.CompositeSignature = hex.EncodeToString(raw)
	if err := VerifyWith(pub, key.PublicKey(), bad); !errors.Is(err, ErrInvalidCompositeSignature) {
		t.Fatalf("tampered composite signature = %v", err)
	}

	// The same message signed under another surface's context must not verify.
	wrongCtx, err := key.Sign("openinfra/eventlog/v1", SigningMessage(both.ManifestSHA256, both.CID))
	if err != nil {
		t.Fatal(err)
	}
	bad = both
	bad.CompositeSignature = hex.EncodeToString(wrongCtx)
	if err := VerifyWith(pub, key.PublicKey(), bad); !errors.Is(err, ErrInvalidCompositeSignature) {
		t.Fatalf("cross-context composite signature = %v", err)
	}

	// Manifest content edited after signing is reported as tampering first.
	edited := both
	edited.APIOrigin = "https://evil.example.org"
	if err := VerifyWith(pub, key.PublicKey(), edited); !errors.Is(err, ErrManifestTampered) {
		t.Fatalf("edited manifest = %v, want ErrManifestTampered", err)
	}
}

func TestVerifyWithCompositeStillRequiresTheEd25519Signature(t *testing.T) {
	key, pub, both, _ := compositeFixture(t)
	bad := both
	bad.Signature = ""
	if err := VerifyWith(pub, key.PublicKey(), bad); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("missing Ed25519 signature = %v, want ErrInvalidSignature", err)
	}
}

func TestSignCompositeRefusesAMismatchedEd25519Half(t *testing.T) {
	key, _, _, _ := compositeFixture(t)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	signedByOther, err := Sign(otherPriv, testManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignComposite(key, signedByOther); err == nil {
		t.Fatal("SignComposite accepted a manifest signed by a different Ed25519 key")
	}
	if _, err := SignComposite(key, testManifest(t)); err == nil {
		t.Fatal("SignComposite accepted an unsigned manifest")
	}
}

func TestReSigningDropsAStaleCompositeSignature(t *testing.T) {
	key, _, both, _ := compositeFixture(t)
	resigned, err := Sign(ed25519.NewKeyFromSeed(key.Seed()[:ed25519.SeedSize]), both)
	if err != nil {
		t.Fatal(err)
	}
	if resigned.CompositeSignature != "" {
		t.Fatal("Sign kept a composite signature it did not produce")
	}
}
