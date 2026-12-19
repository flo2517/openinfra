package eventlog

// ADR-050 stage 1: composite Ed25519 + ML-DSA-65 event-log signatures,
// dual-accept (legacy Ed25519-only entries are covered by eventlog_test.go).

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// compositeTestSigner is a CompositeSigner: an Ed25519 key plus the composite
// key built on it.
type compositeTestSigner struct {
	fakeSigner
	composite *compositesig.PrivateKey
}

func newCompositeTestSigner(t *testing.T) compositeTestSigner {
	t.Helper()
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	return compositeTestSigner{
		fakeSigner: fakeSigner{public: private.Public().(ed25519.PublicKey), private: private},
		composite:  key,
	}
}

func (s compositeTestSigner) CompositePublicKey() []byte { return s.composite.PublicKey() }
func (s compositeTestSigner) SignComposite(payload []byte) ([]byte, error) {
	return s.composite.Sign(CompositeContext, payload)
}

func keysFor(s compositeTestSigner) CompositeKeys {
	keys, err := CompositeKeysFromList(s.composite.PublicKey())
	if err != nil {
		panic(err)
	}
	return keys
}

func TestSignAttachesAVerifiableCompositeSignature(t *testing.T) {
	signer := newCompositeTestSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", []byte("p"), nil)
	if len(entry.CompositeSignature) != compositesig.Composite65.SignatureSize() {
		t.Fatalf("composite signature = %d bytes, want %d", len(entry.CompositeSignature), compositesig.Composite65.SignatureSize())
	}
	if err := VerifyEntryWith(entry, keysFor(signer)); err != nil {
		t.Fatalf("VerifyEntryWith: %v", err)
	}
	if err := VerifyChainWith([]Entry{entry}, keysFor(signer)); err != nil {
		t.Fatalf("VerifyChainWith: %v", err)
	}
	// The composite signature is not part of event_id: a legacy replica of
	// the same event computes the same identity.
	legacy := Sign(signer.fakeSigner, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", []byte("p"), nil)
	if legacy.EventID != entry.EventID {
		t.Fatal("the composite signature must not change event_id")
	}
	if len(legacy.CompositeSignature) != 0 {
		t.Fatal("a signer without a composite identity must produce a legacy entry")
	}
}

func TestCompositeSignatureIsRefusedWhenAnyHalfIsWrong(t *testing.T) {
	signer := newCompositeTestSigner(t)
	other := newCompositeTestSigner(t)
	good := Sign(signer, SubjectWorkloadLifecycle, []byte("w"), 1, ZeroHash, "SCHEDULING", nil, nil)
	for name, mutate := range map[string]func(Entry) Entry{
		"corrupt ML-DSA half": func(e Entry) Entry {
			e.CompositeSignature = append([]byte(nil), e.CompositeSignature...)
			e.CompositeSignature[ed25519.SignatureSize+5] ^= 1
			return e
		},
		"corrupt Ed25519 half of the composite": func(e Entry) Entry {
			e.CompositeSignature = append([]byte(nil), e.CompositeSignature...)
			e.CompositeSignature[0] ^= 1
			return e
		},
		"truncated": func(e Entry) Entry {
			e.CompositeSignature = e.CompositeSignature[:64]
			return e
		},
		"another signer's composite signature": func(e Entry) Entry {
			sig, _ := other.composite.Sign(CompositeContext, SignedBytes(e))
			e.CompositeSignature = sig
			return e
		},
		"signed under another surface context": func(e Entry) Entry {
			sig, _ := signer.composite.Sign("openinfra/metering/v1", SignedBytes(e))
			e.CompositeSignature = sig
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			entry := mutate(good)
			if err := VerifyEntryWith(entry, keysFor(signer)); !errors.Is(err, ErrInvalidCompositeSignature) {
				t.Fatalf("err = %v, want ErrInvalidCompositeSignature", err)
			}
		})
	}

	// The composite signature binds the anchor like the Ed25519 one: moving
	// the entry to another anchor breaks both.
	anchored := Sign(signer, SubjectWorkloadLifecycle, []byte("w"), 2, good.EventID, "RUNNING", nil, &ChainAnchor{LeaseID: 1, BlockHash: [32]byte{9}})
	anchored.ChainAnchor = &ChainAnchor{LeaseID: 2, BlockHash: [32]byte{9}}
	if err := VerifyEntryWith(anchored, keysFor(signer)); err == nil {
		t.Fatal("swapping the chain anchor must invalidate the entry")
	}
}

// The Ed25519 signature stays mandatory: a valid composite signature cannot
// stand in for a broken legacy one.
func TestCompositeEntryStillNeedsTheEd25519Signature(t *testing.T) {
	signer := newCompositeTestSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("w"), 1, ZeroHash, "SCHEDULING", nil, nil)
	entry.Signature[0] ^= 1
	if err := VerifyEntryWith(entry, keysFor(signer)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("err = %v, want ErrInvalidSignature", err)
	}
}

// Dual-accept: legacy entries verify with or without composite keys, and a
// composite signature that cannot be checked (no key for its signer) is
// ignored rather than failing the entry.
func TestLegacyAndUncheckableCompositeEntriesStayAccepted(t *testing.T) {
	signer := newCompositeTestSigner(t)
	legacy := Sign(signer.fakeSigner, SubjectWorkloadLifecycle, []byte("w"), 1, ZeroHash, "SCHEDULING", nil, nil)
	if err := VerifyEntryWith(legacy, keysFor(signer)); err != nil {
		t.Fatalf("legacy entry with composite keys configured: %v", err)
	}
	composite := Sign(signer, SubjectWorkloadLifecycle, []byte("w"), 1, ZeroHash, "SCHEDULING", nil, nil)
	if err := VerifyEntry(composite); err != nil {
		t.Fatalf("composite entry with no keys configured: %v", err)
	}
	unrelated := newCompositeTestSigner(t)
	if err := VerifyEntryWith(composite, keysFor(unrelated)); err != nil {
		t.Fatalf("composite entry whose signer has no listed key: %v", err)
	}
}

func TestCompositeKeysFromListRejectsNonCompositeKeys(t *testing.T) {
	if _, err := CompositeKeysFromList(make([]byte, 32)); err == nil {
		t.Fatal("a bare Ed25519 key must not be accepted as a composite key")
	}
}

// A composite key whose Ed25519 half is another identity must not be usable
// to vouch for this entry's signer.
func TestCompositeKeyMustBeBuiltOnTheEntrySigner(t *testing.T) {
	signer := newCompositeTestSigner(t)
	other := newCompositeTestSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("w"), 1, ZeroHash, "SCHEDULING", nil, nil)
	hostile := CompositeKeys(func([32]byte) []byte { return other.composite.PublicKey() })
	if err := VerifyEntryWith(entry, hostile); !errors.Is(err, ErrInvalidCompositeSignature) {
		t.Fatalf("err = %v, want ErrInvalidCompositeSignature", err)
	}
}

func TestEventlogCompositeContextLiteral(t *testing.T) {
	if CompositeContext != "openinfra/eventlog/v1" {
		t.Fatalf("CompositeContext = %q; the Registrar and the vectors use openinfra/eventlog/v1", CompositeContext)
	}
}
