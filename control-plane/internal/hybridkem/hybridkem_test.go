package hybridkem

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"strconv"
	"testing"
)

func TestGenerateKey(t *testing.T) {
	pk1, sk1, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if got := len(pk1.Bytes()); got != PublicKeySize {
		t.Errorf("public key size = %d, want %d", got, PublicKeySize)
	}
	if got := len(sk1.Bytes()); got != PrivateKeySize {
		t.Errorf("private key size = %d, want %d", got, PrivateKeySize)
	}

	// Two generations must not collide.
	pk2, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if bytes.Equal(pk1.Bytes(), pk2.Bytes()) {
		t.Fatal("two generated public keys are equal")
	}

	// The private key round-trips through its wire format and re-derives the
	// same public key.
	skRT, err := NewPrivateKey(sk1.Bytes())
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	if !bytes.Equal(skRT.Bytes(), sk1.Bytes()) {
		t.Error("private key round-trip changed the seed")
	}
	if !bytes.Equal(skRT.PublicKey().Bytes(), pk1.Bytes()) {
		t.Error("re-derived public key differs")
	}

	// A freshly generated pair seals and opens.
	info := []byte("openinfra-spec-envelope-v2\x00genesis\x00lease")
	plaintext := []byte("workload spec bytes")
	envelope, err := Seal(pk1, info, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(skRT, info, envelope)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("round-trip plaintext mismatch")
	}
}

func TestKeyValidation(t *testing.T) {
	// Wrong lengths are rejected with typed errors.
	if _, err := NewPublicKey(make([]byte, PublicKeySize-1)); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("NewPublicKey(short) = %v, want ErrInvalidPublicKey", err)
	}
	if _, err := NewPublicKey(make([]byte, PublicKeySize+1)); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("NewPublicKey(long) = %v, want ErrInvalidPublicKey", err)
	}
	if _, err := NewPrivateKey(make([]byte, PrivateKeySize-1)); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("NewPrivateKey(short) = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := NewPrivateKey(make([]byte, PrivateKeySize+1)); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("NewPrivateKey(long) = %v, want ErrInvalidPrivateKey", err)
	}

	// Right-length garbage must not panic at parse time. Go's KEM does not
	// content-validate the ML-KEM-768 part, so parsing — and even
	// encapsulating — to garbage can succeed. What matters is that no holder
	// of a generated key can open an envelope sealed to garbage, and that
	// #229's on-chain set_encryption_key validates the format before
	// publishing.
	garbage := bytes.Repeat([]byte{0xa5}, PublicKeySize)
	pk, err := NewPublicKey(garbage)
	if err == nil {
		info := []byte("info")
		if envelope, serr := Seal(pk, info, []byte("pt")); serr == nil {
			_, skOther, gerr := GenerateKey()
			if gerr != nil {
				t.Fatalf("GenerateKey: %v", gerr)
			}
			if _, oerr := Open(skOther, info, envelope); oerr == nil {
				t.Error("envelope sealed to a garbage key opened for an unrelated key")
			}
		}
	}

	// The all-zero public key fails closed (its X25519 part is a low-order
	// point) either at parse time or at encapsulation time.
	zeroPK, err := NewPublicKey(make([]byte, PublicKeySize))
	if err == nil {
		if _, _, err := Encapsulate(zeroPK); err == nil {
			t.Error("Encapsulate with all-zero public key succeeded")
		}
	}
}

func TestEncapsulateDecapsulate(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	ss1, enc1, err := Encapsulate(pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if len(enc1) != EncapsulationSize {
		t.Errorf("encapsulation size = %d, want %d", len(enc1), EncapsulationSize)
	}

	ss2, err := Decapsulate(enc1, sk)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if ss1 != ss2 {
		t.Errorf("decapsulated secret %x != encapsulated secret %x", ss2, ss1)
	}

	// Encapsulation is randomized: two encapsulations to the same key produce
	// different encapsulations. Each has its own shared secret — ML-KEM's
	// shared secret depends on the encapsulation randomness — and each must
	// decapsulate to that secret.
	ss2nd, enc2, err := Encapsulate(pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if bytes.Equal(enc1, enc2) {
		t.Error("two encapsulations to the same key are identical")
	}
	ss3, err := Decapsulate(enc2, sk)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if ss3 != ss2nd {
		t.Error("second encapsulation did not decapsulate to its own shared secret")
	}

	// Wrong key and corrupted encapsulation: per FIPS 203 §7.3 (implicit
	// rejection) these do not fail at the KEM level — they yield a different
	// shared secret. The HPKE AEAD layer (Open) is where the failure surfaces.
	_, skOther, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ssWrongKey, err := Decapsulate(enc1, skOther)
	if err != nil {
		t.Errorf("Decapsulate with wrong key returned an error (want implicit rejection): %v", err)
	}
	if ssWrongKey == ss1 {
		t.Error("wrong key produced the original shared secret")
	}

	corrupt := bytes.Clone(enc1)
	corrupt[0] ^= 0x01
	ssCorrupt, err := Decapsulate(corrupt, sk)
	if err != nil {
		t.Errorf("Decapsulate with corrupted encapsulation returned an error (want implicit rejection): %v", err)
	}
	if ssCorrupt == ss1 {
		t.Error("corrupted encapsulation produced the original shared secret")
	}

	// Wrong length is a typed error.
	if _, err := Decapsulate(enc1[:EncapsulationSize-1], sk); !errors.Is(err, ErrInvalidEncapsulation) {
		t.Errorf("Decapsulate(short) = %v, want ErrInvalidEncapsulation", err)
	}
	if _, err := Decapsulate([]byte{}, sk); !errors.Is(err, ErrInvalidEncapsulation) {
		t.Errorf("Decapsulate(empty) = %v, want ErrInvalidEncapsulation", err)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// The info shape ADR-045 §3 assigns to the caller (issue #229):
	// "openinfra-spec-envelope-v2\0" || genesis_hash || lease_id.
	info := []byte("openinfra-spec-envelope-v2\x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	aad := []byte("additional authenticated data")

	for _, ptLen := range []int{0, 1, 16, 1024, 100_000} {
		plaintext := bytes.Repeat([]byte{byte(ptLen)}, ptLen)
		t.Run(strconv.Itoa(ptLen), func(t *testing.T) {
			envelope, err := Seal(pk, info, plaintext)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if want := EncapsulationSize + ptLen + TagSize; len(envelope) != want {
				t.Errorf("envelope size = %d, want %d", len(envelope), want)
			}
			got, err := Open(sk, info, envelope)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Error("plaintext mismatch")
			}

			envelopeAAD, err := SealWithAAD(pk, info, aad, plaintext)
			if err != nil {
				t.Fatalf("SealWithAAD: %v", err)
			}
			if len(envelopeAAD) != len(envelope) {
				t.Errorf("SealWithAAD envelope size = %d, want %d", len(envelopeAAD), len(envelope))
			}
			gotAAD, err := OpenWithAAD(sk, info, aad, envelopeAAD)
			if err != nil {
				t.Fatalf("OpenWithAAD: %v", err)
			}
			if !bytes.Equal(gotAAD, plaintext) {
				t.Error("AAD plaintext mismatch")
			}
			// Wrong AAD fails.
			if _, err := OpenWithAAD(sk, info, []byte("wrong"), envelopeAAD); !errors.Is(err, ErrOpen) {
				t.Errorf("OpenWithAAD with wrong aad = %v, want ErrOpen", err)
			}
			// The no-AAD Open must not open an AAD-bound envelope.
			if _, err := Open(sk, info, envelopeAAD); !errors.Is(err, ErrOpen) {
				t.Errorf("Open on AAD-bound envelope = %v, want ErrOpen", err)
			}
		})
	}
}

func TestInfoBinding(t *testing.T) {
	// ADR-045 §3: an envelope encrypted for one lease must not open under
	// another lease's (or another chain's) info.
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plaintext := []byte("spec bytes")
	infoA := []byte("openinfra-spec-envelope-v2\x00genesisA\x00leaseA")
	infoB := []byte("openinfra-spec-envelope-v2\x00genesisA\x00leaseB")

	envelope, err := Seal(pk, infoA, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(sk, infoB, envelope); !errors.Is(err, ErrOpen) {
		t.Errorf("Open with another lease's info = %v, want ErrOpen", err)
	}
	if _, err := Open(sk, nil, envelope); !errors.Is(err, ErrOpen) {
		t.Errorf("Open with empty info = %v, want ErrOpen", err)
	}
	// The right info still works.
	if _, err := Open(sk, infoA, envelope); err != nil {
		t.Errorf("Open with the right info: %v", err)
	}
}

func TestTamperedEnvelope(t *testing.T) {
	pk, sk, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	info := []byte("info")
	plaintext := []byte("the workload spec bytes")
	envelope, err := Seal(pk, info, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	flip := func(pos int) []byte {
		bad := bytes.Clone(envelope)
		bad[pos] ^= 0x01
		return bad
	}

	// One flipped bit anywhere in the envelope — encapsulation or AEAD
	// ciphertext, tag included — must make Open fail.
	positions := []int{
		0, 1, 543, 1087, // encapsulation (ML-KEM part)
		1088, 1100, EncapsulationSize - 1, // encapsulation (X25519 part)
		EncapsulationSize, EncapsulationSize + 1,
		len(envelope) - 1, // AEAD ciphertext and tag
	}
	for _, pos := range positions {
		if _, err := Open(sk, info, flip(pos)); !errors.Is(err, ErrOpen) {
			t.Errorf("Open with bit %d flipped = %v, want ErrOpen", pos, err)
		}
	}

	// Truncated envelopes are typed errors, not AEAD failures.
	if _, err := Open(sk, info, envelope[:EncapsulationSize]); !errors.Is(err, ErrInvalidEncapsulation) {
		t.Errorf("Open without AEAD data = %v, want ErrInvalidEncapsulation", err)
	}
	if _, err := Open(sk, info, envelope[:EncapsulationSize+TagSize-1]); !errors.Is(err, ErrInvalidEncapsulation) {
		t.Errorf("Open with truncated AEAD data = %v, want ErrInvalidEncapsulation", err)
	}
}

func TestWrongKeyFails(t *testing.T) {
	pkA, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, skB, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	info := []byte("info")
	envelope, err := Seal(pkA, info, []byte("payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(skB, info, envelope); !errors.Is(err, ErrOpen) {
		t.Errorf("Open with the wrong key = %v, want ErrOpen", err)
	}
}

func TestSuiteIDsMatchStdlib(t *testing.T) {
	// The package's suite must be exactly Go's X-Wing KEM plus the RFC 9180
	// HKDF-SHA256 / ChaCha20Poly1305 suite.
	if KEMID != 0x647a {
		t.Errorf("KEMID = %#04x, want 0x647a (IANA HPKE KEM Identifiers, X-Wing)", KEMID)
	}
	if got := kemXWing.ID(); got != KEMID {
		t.Errorf("crypto/hpke KEM ID = %#04x, want %#04x", got, KEMID)
	}
	if KDFID != 0x0001 {
		t.Errorf("KDFID = %#04x, want 0x0001 (RFC 9180 HKDF-SHA256)", KDFID)
	}
	if kdf, err := hpke.NewKDF(KDFID); err != nil || kdf != hpke.HKDFSHA256() {
		t.Errorf("hpke.NewKDF(%#04x) = %v, %v; want HKDFSHA256", KDFID, kdf, err)
	}
	if AEADID != 0x0003 {
		t.Errorf("AEADID = %#04x, want 0x0003 (RFC 9180 ChaCha20Poly1305)", AEADID)
	}
	if aead, err := hpke.NewAEAD(AEADID); err != nil || aead != hpke.ChaCha20Poly1305() {
		t.Errorf("hpke.NewAEAD(%#04x) = %v, %v; want ChaCha20Poly1305", AEADID, aead, err)
	}
}
