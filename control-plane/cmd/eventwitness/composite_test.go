package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
)

type witnessTestSigner struct {
	private   ed25519.PrivateKey
	composite *compositesig.PrivateKey
}

func newWitnessTestSigner(t *testing.T) witnessTestSigner {
	t.Helper()
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return witnessTestSigner{private: ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), composite: key}
}

func (s witnessTestSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.private.Public().(ed25519.PublicKey))
	return key
}
func (s witnessTestSigner) Sign(payload []byte) [64]byte {
	var sig [64]byte
	copy(sig[:], ed25519.Sign(s.private, payload))
	return sig
}
func (s witnessTestSigner) CompositePublicKey() []byte { return s.composite.PublicKey() }
func (s witnessTestSigner) SignComposite(payload []byte) ([]byte, error) {
	return s.composite.Sign(eventlog.CompositeContext, payload)
}

func TestCompositeKeysFromEnv(t *testing.T) {
	signer := newWitnessTestSigner(t)
	entry := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte("w"), 1, eventlog.ZeroHash, "SCHEDULING", nil, nil)

	t.Setenv("EVENTWITNESS_COMPOSITE_KEYS", "")
	keys, checked, err := compositeKeysFromEnv()
	if err != nil || checked || keys != nil {
		t.Fatalf("unset: keys=%v checked=%v err=%v; want legacy verification only", keys != nil, checked, err)
	}

	t.Setenv("EVENTWITNESS_COMPOSITE_KEYS", hex.EncodeToString(signer.composite.PublicKey()))
	keys, checked, err = compositeKeysFromEnv()
	if err != nil || !checked {
		t.Fatalf("configured: checked=%v err=%v", checked, err)
	}
	if err := eventlog.VerifyChainWith([]eventlog.Entry{entry}, keys); err != nil {
		t.Fatalf("a valid composite entry must verify against the configured key: %v", err)
	}
	entry.CompositeSignature[100] ^= 1
	if err := eventlog.VerifyChainWith([]eventlog.Entry{entry}, keys); err == nil {
		t.Fatal("a corrupt composite signature must be rejected once the key is configured")
	}

	for name, value := range map[string]string{
		"not hex":                             "zz",
		"an Ed25519 key, not a composite one": hex.EncodeToString(make([]byte, 32)),
	} {
		t.Setenv("EVENTWITNESS_COMPOSITE_KEYS", value)
		if _, _, err := compositeKeysFromEnv(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
