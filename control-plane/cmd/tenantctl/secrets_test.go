package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/internal/tenantsecrets"
)

func runSecretsT(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errb bytes.Buffer
	err = runSecrets(args, strings.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), err
}

func TestSecretsInitPhraseRecover(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "tsr.key")
	// init (twice), phrase, recover (twice): every prompt takes one line.
	usePassphrase(t, strings.Repeat("a passphrase\n", 6))

	phrase, stderr, err := runSecretsT(t, "", "init", "--root", root)
	if err != nil {
		t.Fatal(err)
	}
	phrase = strings.TrimSpace(phrase)
	if n := len(strings.Fields(phrase)); n != tenantsecrets.RecoveryWords {
		t.Fatalf("init printed %d words", n)
	}
	if strings.Contains(stderr, phrase) {
		t.Fatal("the phrase must go to stdout only, not into the guidance stream")
	}

	again, _, err := runSecretsT(t, "", "phrase", "--root", root)
	if err != nil || strings.TrimSpace(again) != phrase {
		t.Fatalf("phrase = %q, %v; want the phrase init printed", again, err)
	}

	// Recovery rebuilds the same seed file at a new path.
	rebuilt := filepath.Join(dir, "rebuilt.key")
	if _, _, err := runSecretsT(t, phrase+"\n", "recover", "--root", rebuilt); err != nil {
		t.Fatal(err)
	}
	// Each file is sealed with its own salt, so compare what opens from them.
	usePassphrase(t, "a passphrase\na passphrase\n")
	a, err := loadTenantRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadTenantRoot(rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	pa, _ := a.Phrase()
	pb, _ := b.Phrase()
	if pa != pb {
		t.Fatal("recovered seed differs from the original")
	}
}

func TestSecretsRefusals(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "tsr.key")
	usePassphrase(t, strings.Repeat("a passphrase\n", 4))
	if _, _, err := runSecretsT(t, "", "init", "--root", root); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runSecretsT(t, "", "init", "--root", root); !errors.Is(err, tenantsecrets.ErrRootExists) {
		t.Errorf("second init err = %v, want ErrRootExists", err)
	}
	if _, _, err := runSecretsT(t, "abandon abandon\n", "recover", "--root", filepath.Join(dir, "x.key")); !errors.Is(err, tenantsecrets.ErrBadPhrase) {
		t.Errorf("bad phrase err = %v, want ErrBadPhrase", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.key")); err == nil {
		t.Error("a refused recovery must not create a seed file")
	}
	if _, _, err := runSecretsT(t, "", "init"); err == nil || !strings.Contains(err.Error(), "--root") {
		t.Errorf("missing --root err = %v", err)
	}
	if _, _, err := runSecretsT(t, "", "frobnicate"); err == nil {
		t.Error("unknown subcommand must error")
	}
	if _, _, err := runSecretsT(t, ""); err == nil {
		t.Error("no subcommand must error")
	}
}

func TestReadSecretFlags(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pw")
	if err := os.WriteFile(file, []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSecretFlags([]string{"db-password=" + file})
	if err != nil || len(got) != 1 || got[0].Name != "db-password" || string(got[0].Value) != "hunter2\n" {
		t.Fatalf("readSecretFlags = %v, %v", got, err)
	}
	for name, spec := range map[string]string{
		"no equals":    "db-password",
		"empty name":   "=" + file,
		"empty path":   "x=",
		"bad name":     "../x=" + file,
		"missing file": "x=" + filepath.Join(dir, "nope"),
	} {
		if _, err := readSecretFlags([]string{spec}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := readSecretFlags([]string{"a=" + file, "a=" + file}); !errors.Is(err, tenantsecrets.ErrDuplicateName) {
		t.Errorf("duplicate names: err = %v", err)
	}
	// An error must never echo the value.
	if _, err := readSecretFlags([]string{"x=" + filepath.Join(dir, "nope")}); err != nil && strings.Contains(err.Error(), "hunter2") {
		t.Error("an error leaked a secret value")
	}
}

// CR30-32: a secrets root written before the change is a plain seed. It still
// opens, and without a terminal it is not sealed here.
func TestLegacySecretsRootStillOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsr.key")
	seed := make([]byte, tenantsecrets.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	usePassphrase(t, "")
	want, err := tenantsecrets.RootFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	wantPhrase, _ := want.Phrase()
	phrase, _, err := runSecretsT(t, "", "phrase", "--root", path)
	if err != nil {
		t.Fatalf("the plain root must still open: %v", err)
	}
	if strings.TrimSpace(phrase) != wantPhrase {
		t.Fatal("the plain root opened to another seed")
	}
	raw, _ := os.ReadFile(path)
	if len(raw) != tenantsecrets.SeedSize {
		t.Fatal("without a terminal the plain root must not be rewritten")
	}
}

// A new root is written sealed: the plain seed is not on disk.
func TestNewSecretsRootIsSealed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsr.key")
	usePassphrase(t, "a passphrase\na passphrase\n")
	if _, _, err := runSecretsT(t, "", "init", "--root", path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !tenantkeystore.IsEncrypted(raw) {
		t.Fatal("a new secrets root must be sealed under a passphrase")
	}
}
