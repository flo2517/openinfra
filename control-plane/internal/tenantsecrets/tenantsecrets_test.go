package tenantsecrets

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/mailbox"
)

func TestEnvelopeBoundMatchesMailbox(t *testing.T) {
	if MaxEnvelopeBytes != mailbox.MaxEnvelopeBytes {
		t.Fatalf("MaxEnvelopeBytes = %d, mailbox enforces %d", MaxEnvelopeBytes, mailbox.MaxEnvelopeBytes)
	}
}

func TestValueBoundMatchesMailbox(t *testing.T) {
	if MaxSecretBytes != mailbox.MaxSecretValueBytes {
		t.Fatalf("MaxSecretBytes = %d, mailbox allows for %d", MaxSecretBytes, mailbox.MaxSecretValueBytes)
	}
}

// BIP-39 reference vectors for 256-bit entropy (trezor/python-mnemonic
// vectors.json, English).
func TestPhraseBIP39Vectors(t *testing.T) {
	vectors := []struct {
		seedByte byte
		phrase   string
	}{
		{0x00, strings.Repeat("abandon ", 23) + "art"},
		{0x7f, strings.Repeat("legal winner thank year wave sausage worth useful ", 2) + "legal winner thank year wave sausage worth title"},
		{0x80, strings.Repeat("letter advice cage absurd amount doctor acoustic avoid ", 2) + "letter advice cage absurd amount doctor acoustic bless"},
		{0xff, strings.Repeat("zoo ", 23) + "vote"},
	}
	for _, v := range vectors {
		seed := bytes.Repeat([]byte{v.seedByte}, SeedSize)
		root, err := RootFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		got, err := root.Phrase()
		if err != nil {
			t.Fatal(err)
		}
		if got != v.phrase {
			t.Errorf("seed %#02x: phrase = %q, want %q", v.seedByte, got, v.phrase)
		}
		back, err := RootFromPhrase(v.phrase)
		if err != nil {
			t.Fatalf("seed %#02x: %v", v.seedByte, err)
		}
		if !bytes.Equal(back.Seed(), seed) {
			t.Errorf("seed %#02x: phrase did not round-trip", v.seedByte)
		}
	}
}

func TestPhraseRoundTripRandomRoot(t *testing.T) {
	root, err := GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	phrase, err := root.Phrase()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(phrase)); n != RecoveryWords {
		t.Fatalf("%d words, want %d", n, RecoveryWords)
	}
	back, err := RootFromPhrase(phrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.PublicKey().Bytes(), root.PublicKey().Bytes()) {
		t.Fatal("recovered root has a different public key")
	}
}

func TestPhraseRefusals(t *testing.T) {
	good := strings.Repeat("abandon ", 23) + "art"
	cases := map[string]string{
		"empty":          "",
		"12 words":       strings.Repeat("abandon ", 11) + "about",
		"25 words":       good + " art",
		"unknown word":   strings.Repeat("abandon ", 23) + "arty",
		"bad checksum":   strings.Repeat("abandon ", 23) + "zoo",
		"uppercase word": strings.Repeat("abandon ", 23) + "ART",
	}
	for name, phrase := range cases {
		if _, err := RootFromPhrase(phrase); !errors.Is(err, ErrBadPhrase) {
			t.Errorf("%s: err = %v, want ErrBadPhrase", name, err)
		}
	}
	if _, err := RootFromPhrase(good); err != nil {
		t.Fatalf("the control phrase must parse: %v", err)
	}
}

func TestSeedFileRoundTripPermsAndNoOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "tsr.key")
	root, err := GenerateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("seed file mode = %o, want 600", perm)
	}
	back, err := LoadRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Seed(), root.Seed()) {
		t.Fatal("seed did not round-trip")
	}
	other, _ := GenerateRoot()
	if err := other.Save(path); !errors.Is(err, ErrRootExists) {
		t.Fatalf("second Save err = %v, want ErrRootExists", err)
	}
	again, _ := LoadRoot(path)
	if !bytes.Equal(again.Seed(), root.Seed()) {
		t.Fatal("the existing seed file was overwritten")
	}
}

func TestLoadRootRefusesWrongLengthAndMissing(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, make([]byte, 31), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoot(short); !errors.Is(err, ErrBadSeedFile) {
		t.Fatalf("err = %v, want ErrBadSeedFile", err)
	}
	if b, _ := os.ReadFile(short); len(b) != 31 {
		t.Fatal("a wrong-length seed file must be left untouched")
	}
	if _, err := LoadRoot(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("a missing seed file must error")
	}
}

func TestWrapUnwrapDEK(t *testing.T) {
	root, _ := GenerateRoot()
	id, _ := SecretID("db-password")
	dek, err := NewDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := root.WrapDEK(id, 1, dek)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, dek[:]) {
		t.Fatal("wrapped DEK contains the plaintext key")
	}
	got, err := root.UnwrapDEK(id, 1, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if got != dek {
		t.Fatal("DEK did not round-trip")
	}
}

func TestUnwrapRefusals(t *testing.T) {
	root, _ := GenerateRoot()
	other, _ := GenerateRoot()
	id, _ := SecretID("a")
	otherID, _ := SecretID("b")
	dek, _ := NewDEK()
	wrapped, _ := root.WrapDEK(id, 1, dek)

	if _, err := root.UnwrapDEK(otherID, 1, wrapped); err == nil {
		t.Error("a DEK wrapped for one secret opened under another")
	}
	if _, err := root.UnwrapDEK(id, 2, wrapped); err == nil {
		t.Error("a DEK wrapped for one version opened under another")
	}
	if _, err := other.UnwrapDEK(id, 1, wrapped); err == nil {
		t.Error("a DEK opened under a different root")
	}
	// ADR-050 test 3: tampering with either the ML-KEM or the X25519 share
	// must fail. The encapsulation is ML-KEM ct (1088) || X25519 pk (32).
	for name, pos := range map[string]int{"ml-kem share": 10, "x25519 share": 1100, "aead body": len(wrapped) - 1} {
		bad := bytes.Clone(wrapped)
		bad[pos] ^= 0x01
		if _, err := root.UnwrapDEK(id, 1, bad); err == nil {
			t.Errorf("tampered %s still unwrapped", name)
		}
	}
}

func TestSealOpenValue(t *testing.T) {
	id, _ := SecretID("token")
	dek, _ := NewDEK()
	value := []byte("canary-secret-value")
	sealed, err := SealValue(dek, id, 3, value)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, value) {
		t.Fatal("sealed value contains the plaintext")
	}
	got, err := OpenValue(dek, id, 3, sealed)
	if err != nil || !bytes.Equal(got, value) {
		t.Fatalf("OpenValue = %q, %v", got, err)
	}
	otherID, _ := SecretID("other")
	if _, err := OpenValue(dek, otherID, 3, sealed); !errors.Is(err, ErrOpenValue) {
		t.Error("value opened under another secret id")
	}
	if _, err := OpenValue(dek, id, 4, sealed); !errors.Is(err, ErrOpenValue) {
		t.Error("value opened under another version")
	}
	other, _ := NewDEK()
	if _, err := OpenValue(other, id, 3, sealed); !errors.Is(err, ErrOpenValue) {
		t.Error("value opened under another DEK")
	}
	if _, err := OpenValue(dek, id, 3, sealed[:5]); !errors.Is(err, ErrOpenValue) {
		t.Error("truncated value opened")
	}
	if _, err := SealValue(dek, id, 1, make([]byte, MaxSecretBytes+1)); !errors.Is(err, ErrSecretTooLarge) {
		t.Error("oversize value sealed")
	}
}

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"a", "db-password", "API_KEY.v2", "0abc", strings.Repeat("a", MaxNameBytes)} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", ".hidden", "-x", "_x", "a/b", `a\b`, "a b", "a\x00b", "é", "../etc/passwd", strings.Repeat("a", MaxNameBytes+1)} {
		if err := ValidateName(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%q accepted (err=%v)", bad, err)
		}
	}
}

func TestSecretIDIsDeterministicAndDistinct(t *testing.T) {
	a1, _ := SecretID("a")
	a2, _ := SecretID("a")
	b, _ := SecretID("b")
	if a1 != a2 || a1 == b {
		t.Fatal("secret id must be deterministic and name-dependent")
	}
	if _, err := SecretID("../x"); !errors.Is(err, ErrInvalidName) {
		t.Fatal("SecretID must refuse an invalid name")
	}
}

func TestValidateSet(t *testing.T) {
	v := []byte("x")
	many := make([]Secret, 0, MaxSecretsPerLease+1)
	for i := 0; i <= MaxSecretsPerLease; i++ {
		many = append(many, Secret{Name: "s" + string(rune('a'+i)), Value: v})
	}
	if err := ValidateSet(many[:MaxSecretsPerLease]); err != nil {
		t.Fatalf("exactly %d secrets must pass: %v", MaxSecretsPerLease, err)
	}
	if err := ValidateSet(many); !errors.Is(err, ErrTooManySecrets) {
		t.Errorf("17 secrets: err = %v", err)
	}
	if err := ValidateSet([]Secret{{"a", v}, {"a", v}}); !errors.Is(err, ErrDuplicateName) {
		t.Errorf("duplicate: err = %v", err)
	}
	if err := ValidateSet([]Secret{{"a", nil}}); !errors.Is(err, ErrEmptySecret) {
		t.Errorf("empty: err = %v", err)
	}
	if err := ValidateSet([]Secret{{"a/b", v}}); !errors.Is(err, ErrInvalidName) {
		t.Errorf("bad name: err = %v", err)
	}
	if err := ValidateSet([]Secret{{"a", make([]byte, MaxSecretBytes)}}); err != nil {
		t.Errorf("a 64 KiB secret must pass: %v", err)
	}
	if err := ValidateSet([]Secret{{"a", make([]byte, MaxSecretBytes+1)}}); !errors.Is(err, ErrSecretTooLarge) {
		t.Errorf("65 KiB: err = %v", err)
	}
	// Four 64 KiB secrets already fill the 256 KiB envelope with their names.
	full := []Secret{{"a", make([]byte, MaxSecretBytes)}, {"b", make([]byte, MaxSecretBytes)}, {"c", make([]byte, MaxSecretBytes)}, {"d", make([]byte, MaxSecretBytes)}}
	if err := ValidateSet(full); !errors.Is(err, ErrSetTooLarge) {
		t.Errorf("four 64 KiB secrets: err = %v, want ErrSetTooLarge", err)
	}
	if err := ValidateSet(full[:3]); err != nil {
		t.Errorf("three 64 KiB secrets must pass: %v", err)
	}
}
