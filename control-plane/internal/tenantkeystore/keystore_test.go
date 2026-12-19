package tenantkeystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testSeed(t *testing.T) []byte {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, SeedLen)
	return seed
}

func TestSealOpenRoundTrip(t *testing.T) {
	seed := testSeed(t)
	blob, err := Seal(seed, []byte("correct horse"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !IsEncrypted(blob) {
		t.Fatal("sealed blob not recognised as a keystore")
	}
	if bytes.Contains(blob, seed) || bytes.Contains(blob, []byte(strings.Repeat("\x42", 8))) {
		t.Fatal("keystore contains the plaintext seed")
	}
	got, err := Open(blob, []byte("correct horse"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, seed) {
		t.Fatal("round trip changed the seed")
	}
}

func TestOpenWrongPassphrase(t *testing.T) {
	blob, err := Seal(testSeed(t), []byte("right"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(blob, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("want ErrWrongPassphrase, got %v", err)
	}
	if _, err := Open(blob, nil); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("empty passphrase: want ErrWrongPassphrase, got %v", err)
	}
}

func TestOpenRejectsTamperedCiphertext(t *testing.T) {
	blob, err := Seal(testSeed(t), []byte("pw"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	var f file
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	// Flip the first hex digit of the ciphertext.
	c := []byte(f.Ciphertext)
	if c[0] == '0' {
		c[0] = '1'
	} else {
		c[0] = '0'
	}
	f.Ciphertext = string(c)
	tampered, _ := json.Marshal(f)
	if _, err := Open(tampered, []byte("pw")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("tampered ciphertext: want ErrWrongPassphrase, got %v", err)
	}
}

func TestOpenRejectsOutOfBoundsKDF(t *testing.T) {
	blob, err := Seal(testSeed(t), []byte("pw"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	var f file
	if err := json.Unmarshal(blob, &f); err != nil {
		t.Fatal(err)
	}
	f.KDF.MemKiB = maxArgonMemKiB + 1
	hostile, _ := json.Marshal(f)
	if _, err := Open(hostile, []byte("pw")); err == nil || errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("hostile KDF cost must be refused before derivation, got %v", err)
	}
}

func TestIsEncryptedRejectsRawSeed(t *testing.T) {
	if IsEncrypted(testSeed(t)) {
		t.Fatal("raw seed bytes reported as a keystore")
	}
}

func TestSealRejectsBadInput(t *testing.T) {
	if _, err := Seal(make([]byte, 31), []byte("pw")); err == nil {
		t.Fatal("31-byte seed accepted")
	}
	if _, err := Seal(testSeed(t), nil); err == nil {
		t.Fatal("empty passphrase accepted")
	}
}

func TestSealUsesFreshSaltAndNonce(t *testing.T) {
	a, _ := Seal(testSeed(t), []byte("pw"))
	b, _ := Seal(testSeed(t), []byte("pw"))
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same seed are identical: salt or nonce reused")
	}
}
