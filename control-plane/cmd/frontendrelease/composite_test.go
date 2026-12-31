package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cliFixture runs keygen and builds an unsigned manifest in a temp dir.
func cliFixture(t *testing.T) (dir, key string) {
	t.Helper()
	dir = t.TempDir()
	key = filepath.Join(dir, "release.key")
	if err := run([]string{"keygen", "-out", key}); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	site := filepath.Join(dir, "site")
	if err := os.Mkdir(site, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"manifest", "-dir", site, "-cid", "bafy-cli-test", "-out", filepath.Join(dir, "unsigned.json")}); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return dir, key
}

func TestKeygenWritesCompositeIdentityOwnerOnly(t *testing.T) {
	_, key := cliFixture(t)
	info, err := os.Stat(key + ".mldsa")
	if err != nil {
		t.Fatalf("no ML-DSA seed written: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("seed mode = %v, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(key + ".composite.pub.hex")
	if err != nil || len(strings.TrimSpace(string(raw))) != 2*1984 {
		t.Fatalf("composite public key file: %d chars, %v; want %d hex chars", len(strings.TrimSpace(string(raw))), err, 2*1984)
	}
}

func TestSignVerifyDualSignatureAndStripping(t *testing.T) {
	dir, key := cliFixture(t)
	unsigned := filepath.Join(dir, "unsigned.json")
	signed := filepath.Join(dir, "signed.json")
	if err := run([]string{"sign", "-key", key, "-manifest", unsigned, "-out", signed}); err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub, compositePub := key+".pub.hex", key+".composite.pub.hex"
	if err := run([]string{"verify", "-pubkey", pub, "-composite-pubkey", compositePub, "-manifest", signed}); err != nil {
		t.Fatalf("verify with composite key: %v", err)
	}
	if err := run([]string{"verify", "-pubkey", pub, "-manifest", signed}); err != nil {
		t.Fatalf("verify without composite key: %v", err)
	}

	// An Ed25519-only signing (no .mldsa next to the key) fails the composite check.
	legacyKey := filepath.Join(dir, "legacy.key")
	if err := os.Rename(key, legacyKey); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(key+".pub.hex", legacyKey+".pub.hex"); err != nil {
		t.Fatal(err)
	}
	// legacyKey has no .mldsa sibling, so it signs Ed25519-only.
	legacySigned := filepath.Join(dir, "legacy-signed.json")
	if err := run([]string{"sign", "-key", legacyKey, "-manifest", unsigned, "-out", legacySigned}); err != nil {
		t.Fatalf("legacy sign: %v", err)
	}
	if err := run([]string{"verify", "-pubkey", legacyKey + ".pub.hex", "-manifest", legacySigned}); err != nil {
		t.Fatalf("legacy verify: %v", err)
	}
	if err := run([]string{"verify", "-pubkey", legacyKey + ".pub.hex", "-composite-pubkey", compositePub, "-manifest", legacySigned}); err == nil {
		t.Fatal("an Ed25519-only manifest passed verify with a composite key")
	}
}

func TestSignRefusesALooseMLDSASeed(t *testing.T) {
	dir, key := cliFixture(t)
	if err := os.Chmod(key+".mldsa", 0o644); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"sign", "-key", key, "-manifest", filepath.Join(dir, "unsigned.json"), "-out", filepath.Join(dir, "signed.json")})
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("sign with a group-readable seed = %v, want a chmod 600 refusal", err)
	}
}

func TestSignRefusesALooseReleaseKey(t *testing.T) {
	dir, key := cliFixture(t)
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"sign", "-key", key, "-manifest", filepath.Join(dir, "unsigned.json"), "-out", filepath.Join(dir, "signed.json")})
	if err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("sign with a group-readable key = %v, want a chmod 600 refusal", err)
	}
}

func TestKeygenNeverOpensAnExistingPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	key := filepath.Join(dir, "release.key")
	if err := os.Symlink(target, key); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", "-out", key}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("keygen on a dangling link = %v", err)
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("the key was written through the link")
	}
}
