package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantkeystore"
)

// usePassphrase feeds the prompts from a fixed stdin for one test.
func usePassphrase(t *testing.T, lines string) {
	t.Helper()
	saved := stdinReader
	stdinReader = bufio.NewReader(strings.NewReader(lines))
	t.Cleanup(func() { stdinReader = saved })
}

func TestQueueConsumerKeyWritesPrivateAndPrintsPublic(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	usePassphrase(t, "a passphrase\na passphrase\n")
	var stdout bytes.Buffer
	if err := runQueueConsumerKey([]string{"--out", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	pub := strings.TrimSpace(stdout.String())
	if raw, err := hex.DecodeString(pub); err != nil || len(raw) == 0 {
		t.Fatalf("stdout is not a public key in hex: %v", err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v, want 0600", info.Mode().Perm())
	}
	priv, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !tenantkeystore.IsEncrypted(priv) {
		t.Fatal("the private key is not sealed under a passphrase (CR30-32)")
	}
	if strings.Contains(stdout.String(), hex.EncodeToString(priv)) {
		t.Fatal("the private key was printed")
	}
}

// CR30-32: the consumer's private key is sealed like the wallet, and opens with its passphrase.
func TestConsumerKeyIsSealedAndOpensWithItsPassphrase(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	usePassphrase(t, "a passphrase\na passphrase\n")
	var stdout bytes.Buffer
	if err := runQueueConsumerKey([]string{"--out", out}, &stdout); err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(stdout.String())

	usePassphrase(t, "a passphrase\n")
	sk, err := readConsumerPrivateKey(out)
	if err != nil {
		t.Fatalf("open the sealed consumer key: %v", err)
	}
	if got := hex.EncodeToString(sk.PublicKey().Bytes()); got != want {
		t.Fatal("the opened key is not the one whose public half was printed")
	}
	raw, _ := os.ReadFile(out)
	if !tenantkeystore.IsEncrypted(raw) {
		t.Fatal("opening must not write the key back in the clear")
	}
}

func TestConsumerKeyWrongPassphraseIsRefused(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	usePassphrase(t, "a passphrase\na passphrase\n")
	if err := runQueueConsumerKey([]string{"--out", out}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	usePassphrase(t, "not the passphrase\n")
	if _, err := readConsumerPrivateKey(out); err == nil {
		t.Fatal("a wrong passphrase must refuse the key")
	}
}

// A key written before the change is plain hex. It keeps working; without a
// terminal it is not re-sealed here (no prompt may consume a script's stdin).
func TestLegacyPlainConsumerKeyStillOpens(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	if err := os.WriteFile(out, []byte(hex.EncodeToString(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	usePassphrase(t, "")
	if _, err := readConsumerPrivateKey(out); err != nil {
		t.Fatalf("the plain key must still open: %v", err)
	}
}

func TestQueueConsumerKeyRefusesAnExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "consumer.priv")
	if err := os.WriteFile(out, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runQueueConsumerKey([]string{"--out", out}, &bytes.Buffer{}); err == nil {
		t.Fatal("want a refusal for an existing file")
	}
	kept, _ := os.ReadFile(out)
	if string(kept) != "keep me" {
		t.Fatal("the existing file was overwritten")
	}
}

func TestQueueConsumerKeyNeedsOut(t *testing.T) {
	if err := runQueueConsumerKey(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("want an error without --out")
	}
}
