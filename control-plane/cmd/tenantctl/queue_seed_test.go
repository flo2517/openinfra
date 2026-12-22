package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantwallet"
)

func fixedPass(p string) tenantwallet.PassphraseFunc {
	return func(string) ([]byte, error) { return []byte(p), nil }
}

func writeWallet(t *testing.T, dir string, sealed bool) string {
	t.Helper()
	wallet := filepath.Join(dir, "tenant.key")
	seed := bytes.Repeat([]byte{7}, 32)
	blob := seed
	if sealed {
		var err error
		blob, err = tenantkeystore.Seal(seed, []byte("pw"))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(wallet, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	return wallet
}

func TestMLDSASeedPlaintextWalletKeepsPlainSeedFile(t *testing.T) {
	wallet := writeWallet(t, t.TempDir(), false)
	seed, err := loadOrCreateMLDSASeed(wallet, fixedPass("unused"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(mldsaSeedPath(wallet))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, seed) {
		t.Fatal("a plaintext wallet keeps a raw seed file")
	}
}

func TestMLDSASeedSealedWithWalletPassphrase(t *testing.T) {
	wallet := writeWallet(t, t.TempDir(), true)
	first, err := loadOrCreateMLDSASeed(wallet, fixedPass("pw"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(mldsaSeedPath(wallet))
	if err != nil {
		t.Fatal(err)
	}
	if !tenantkeystore.IsEncrypted(raw) {
		t.Fatal("a sealed wallet must get a sealed seed file")
	}
	if bytes.Contains(raw, first) {
		t.Fatal("the seed must not appear in the file in the clear")
	}
	second, err := loadOrCreateMLDSASeed(wallet, fixedPass("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the sealed seed must be reopened, not regenerated")
	}
	if _, err := loadOrCreateMLDSASeed(wallet, fixedPass("wrong")); err == nil {
		t.Fatal("a wrong passphrase must not open the seed")
	}
}

func TestMLDSASeedRefusesUnsealedFileBesideSealedWallet(t *testing.T) {
	dir := t.TempDir()
	wallet := writeWallet(t, dir, true)
	if err := os.WriteFile(mldsaSeedPath(wallet), bytes.Repeat([]byte{9}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOrCreateMLDSASeed(wallet, fixedPass("pw"))
	if err == nil || !strings.Contains(err.Error(), "refusing to use it") {
		t.Fatalf("want a refusal, got %v", err)
	}
	raw, _ := os.ReadFile(mldsaSeedPath(wallet))
	if !bytes.Equal(raw, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("the unsealed file must not be modified")
	}
}

func TestMLDSASeedSealedCreateNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.mldsa")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := createSealedMLDSASeed(path, fixedPass("pw"))
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("want an exists error, got %v", err)
	}
}
