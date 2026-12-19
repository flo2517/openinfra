package compositesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"testing"
)

const testCtx = "openinfra/test/v1"

func testKey(t *testing.T, ps ParamSet, fill byte) *PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{fill}, SeedSize)
	k, err := NewPrivateKey(ps, seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	return k
}

func TestSizes(t *testing.T) {
	for _, tc := range []struct {
		ps       ParamSet
		pub, sig int
	}{
		{Composite65, 32 + 1952, 64 + 3309},
		{Composite87, 32 + 2592, 64 + 4627},
	} {
		k := testKey(t, tc.ps, 7)
		if got := len(k.PublicKey()); got != tc.pub || got != tc.ps.PublicKeySize() {
			t.Errorf("%s public key = %d, want %d", tc.ps, got, tc.pub)
		}
		sig, err := k.Sign(testCtx, []byte("m"))
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != tc.sig || len(sig) != tc.ps.SignatureSize() {
			t.Errorf("%s signature = %d, want %d", tc.ps, len(sig), tc.sig)
		}
	}
}

func TestRoundTripBothParamSets(t *testing.T) {
	for _, ps := range []ParamSet{Composite65, Composite87} {
		k, err := GenerateKey(ps)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("hello composite")
		sig, err := k.Sign(testCtx, msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(k.PublicKey(), testCtx, msg, sig); err != nil {
			t.Fatalf("%s: valid signature rejected: %v", ps, err)
		}
		// Hedged ML-DSA: two signatures differ but both verify.
		sig2, _ := k.Sign(testCtx, msg)
		if bytes.Equal(sig, sig2) {
			t.Errorf("%s: ML-DSA half should be hedged (fresh randomness)", ps)
		}
		if err := Verify(k.PublicKey(), testCtx, msg, sig2); err != nil {
			t.Errorf("%s: second signature rejected: %v", ps, err)
		}
	}
}

// ADR-050 test 1: a signature verifies only if both components verify.
func TestBothHalvesRequired(t *testing.T) {
	k := testKey(t, Composite65, 1)
	msg := []byte("both or nothing")
	sig, _ := k.Sign(testCtx, msg)
	pub := k.PublicKey()

	corruptEd := append([]byte(nil), sig...)
	corruptEd[0] ^= 1
	if err := Verify(pub, testCtx, msg, corruptEd); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("corrupt Ed25519 half: err = %v", err)
	}
	corruptML := append([]byte(nil), sig...)
	corruptML[ed25519.SignatureSize+10] ^= 1
	if err := Verify(pub, testCtx, msg, corruptML); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("corrupt ML-DSA half: err = %v", err)
	}
	// Stripping either half (length no longer matches) fails.
	if err := Verify(pub, testCtx, msg, sig[:ed25519.SignatureSize]); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("Ed25519-only: err = %v", err)
	}
	if err := Verify(pub, testCtx, msg, sig[ed25519.SignatureSize:]); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("ML-DSA-only: err = %v", err)
	}
	// Wrong message / wrong key / wrong context.
	if err := Verify(pub, testCtx, []byte("other"), sig); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("wrong message: err = %v", err)
	}
	if err := Verify(testKey(t, Composite65, 2).PublicKey(), testCtx, msg, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("wrong key: err = %v", err)
	}
	if err := Verify(pub, "openinfra/other/v1", msg, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("wrong context: err = %v", err)
	}
}

// A key whose Ed25519 half is right and ML-DSA half belongs to another key
// (and the reverse) must not verify: both halves are bound to the same pair.
func TestMixedKeyHalvesRejected(t *testing.T) {
	a := testKey(t, Composite65, 1)
	b := testKey(t, Composite65, 2)
	msg := []byte("mix")
	sigA, _ := a.Sign(testCtx, msg)
	sigB, _ := b.Sign(testCtx, msg)
	mixed := append(append([]byte(nil), sigA[:ed25519.SignatureSize]...), sigB[ed25519.SignatureSize:]...)
	for name, pub := range map[string][]byte{"A": a.PublicKey(), "B": b.PublicKey()} {
		if err := Verify(pub, testCtx, msg, mixed); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("mixed signature under %s: err = %v", name, err)
		}
	}
}

// ADR-050 test 1: a half replayed as a stand-alone signature over the raw
// message fails, and a stand-alone half over the raw message does not make a
// valid composite. The domain prefix is what prevents it.
func TestStandaloneHalvesDoNotCompose(t *testing.T) {
	k := testKey(t, Composite65, 3)
	msg := []byte("raw message")
	pub := k.PublicKey()

	edRaw := ed25519.Sign(k.ed, msg)
	mlRaw, err := k.ml.SignDeterministic(msg, &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	forged := append(append([]byte(nil), edRaw...), mlRaw...)
	if err := Verify(pub, testCtx, msg, forged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("stand-alone halves over the raw message composed into a valid signature: %v", err)
	}

	// Conversely, the halves of a real composite signature are not valid
	// stand-alone signatures over the raw message.
	sig, _ := k.Sign(testCtx, msg)
	if ed25519.Verify(ed25519.PublicKey(pub[:32]), msg, sig[:64]) {
		t.Error("Ed25519 half verifies stand-alone over the raw message")
	}
	if mldsa.Verify(k.ml.PublicKey(), msg, sig[64:], &mldsa.Options{}) == nil {
		t.Error("ML-DSA half verifies stand-alone over the raw message")
	}
}

// ADR-050 test 1: ML-DSA-65 never verifies against an ML-DSA-87 key, and the
// reverse. The key length differs and the parameter set is bound in M'.
func TestParamSetsDoNotCross(t *testing.T) {
	k65 := testKey(t, Composite65, 4)
	k87 := testKey(t, Composite87, 4)
	msg := []byte("cross")
	s65, _ := k65.Sign(testCtx, msg)
	s87, _ := k87.Sign(testCtx, msg)
	if err := Verify(k87.PublicKey(), testCtx, msg, s65); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("65 signature under 87 key: %v", err)
	}
	if err := Verify(k65.PublicKey(), testCtx, msg, s87); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("87 signature under 65 key: %v", err)
	}

	// Even with identical component keys, the parameter-set byte in M' binds
	// the signature to its set: M' differs.
	m65, _ := framed(Composite65, testCtx, msg)
	m87, _ := framed(Composite87, testCtx, msg)
	if bytes.Equal(m65, m87) {
		t.Error("framed message must differ between parameter sets")
	}
}

func TestContextValidation(t *testing.T) {
	k := testKey(t, Composite65, 5)
	if _, err := k.Sign("", []byte("x")); !errors.Is(err, ErrInvalidContext) {
		t.Errorf("empty context: %v", err)
	}
	if _, err := k.Sign(string(make([]byte, 256)), []byte("x")); !errors.Is(err, ErrInvalidContext) {
		t.Errorf("oversized context: %v", err)
	}
	sig, _ := k.Sign(testCtx, []byte("x"))
	if err := Verify(k.PublicKey(), "", []byte("x"), sig); !errors.Is(err, ErrInvalidContext) {
		t.Errorf("verify with empty context: %v", err)
	}
	// The length prefix means ctx/message boundaries cannot be shifted.
	a, _ := framed(Composite65, "ab", []byte("c"))
	b, _ := framed(Composite65, "a", []byte("bc"))
	if bytes.Equal(a, b) {
		t.Error("ctx/message boundary is ambiguous")
	}
}

func TestInvalidPublicKeyAndSeed(t *testing.T) {
	if err := Verify(make([]byte, 100), testCtx, nil, nil); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("short public key: %v", err)
	}
	if _, err := NewPrivateKey(ParamSet(9), make([]byte, SeedSize)); !errors.Is(err, ErrUnknownParamSet) {
		t.Errorf("unknown param set: %v", err)
	}
	if _, err := NewPrivateKey(Composite65, make([]byte, 31)); err == nil {
		t.Error("short seed accepted")
	}
}

func TestShortIDStable(t *testing.T) {
	k := testKey(t, Composite65, 6)
	id := k.ShortID()
	if id != ShortID(k.PublicKey()) {
		t.Error("ShortID mismatch")
	}
	other := testKey(t, Composite65, 8).ShortID()
	if id == other {
		t.Error("distinct keys share a short id")
	}
}
