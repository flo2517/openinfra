package tenantclient

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 5869 test case 1: the HKDF implementation must match the standard.
func TestHKDFMatchesRFC5869TestCase1(t *testing.T) {
	ikm, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	got := hkdfExpand(hkdfExtract(salt, ikm), info, 42)
	if hex.EncodeToString(got) != want {
		t.Fatalf("HKDF = %x, want %s", got, want)
	}
}

func TestDeriveSpecSaltIsDeterministicAndPerWorkload(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, 32)
	const first = "11111111-1111-4111-8111-111111111111"
	const second = "22222222-2222-4222-8222-222222222222"
	a, err := DeriveSpecSalt(seed, testGenesis, first)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := DeriveSpecSalt(seed, testGenesis, first)
	if !bytes.Equal(a, again) {
		t.Fatal("the same key and workload id gave different salts: a retry would not reproduce the spec")
	}
	if len(a) != SaltLen {
		t.Fatalf("salt length %d", len(a))
	}
	b, _ := DeriveSpecSalt(seed, testGenesis, second)
	if bytes.Equal(a, b) {
		t.Fatal("two workloads share a salt")
	}
	other, _ := DeriveSpecSalt(bytes.Repeat([]byte{8}, 32), testGenesis, first)
	if bytes.Equal(a, other) {
		t.Fatal("two keys share a salt")
	}
}

func TestDeriveSpecSaltRefusesBadInputs(t *testing.T) {
	if _, err := DeriveSpecSalt(make([]byte, 31), testGenesis, "11111111-1111-4111-8111-111111111111"); err == nil {
		t.Fatal("a 31-byte seed was accepted")
	}
	if _, err := DeriveSpecSalt(make([]byte, 32), testGenesis, "not-a-uuid"); err == nil {
		t.Fatal("a non-UUID workload id was accepted")
	}
}

// testGenesis is a fixed stand-in for a chain's genesis block hash.
var testGenesis = [32]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

// TestDeriveSpecSaltPinnedVector pins one salt, so the CLI and the TypeScript
// SDK can be checked against it. The value was computed by an independent
// HKDF-SHA256 in Python (hmac and hashlib) from the same inputs.
func TestDeriveSpecSaltPinnedVector(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	got, err := DeriveSpecSalt(seed, testGenesis, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	const want = "ac8fdcdb089c8bd4cdfa021e66664e694221890e4a3166e0c10786bd6b9daff4"
	if hex.EncodeToString(got) != want {
		t.Fatalf("salt = %x, want %s", got, want)
	}
}

// Only the canonical spelling of a workload id derives a salt: another
// spelling of the same UUID would give another salt for the same workload.
func TestDeriveSpecSaltRefusesNonCanonicalSpellings(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	for _, id := range []string{
		"11111111-1111-4111-8111-11111111111A",
		"{11111111-1111-4111-8111-111111111111}",
		"urn:uuid:11111111-1111-4111-8111-111111111111",
		"111111111111411181111111111111111",
	} {
		if _, err := DeriveSpecSalt(seed, testGenesis, id); err == nil {
			t.Fatalf("non-canonical id %q derived a salt", id)
		}
	}
}
