package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	a, _ := os.ReadFile(root)
	b, _ := os.ReadFile(rebuilt)
	if !bytes.Equal(a, b) {
		t.Fatal("recovered seed differs from the original")
	}
}

func TestSecretsRefusals(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "tsr.key")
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
