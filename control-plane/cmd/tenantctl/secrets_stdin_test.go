package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The recovery phrase and the passphrase lines that follow it arrive on one
// piped stdin. The phrase must not swallow them.
func TestRecoverReadsThePhraseAndThePassphrasesFromPipedStdin(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "a.key")
	usePassphrase(t, "a passphrase\na passphrase\n")
	phrase, _, err := runSecretsT(t, "", "init", "--root", root)
	if err != nil {
		t.Fatal(err)
	}
	phrase = strings.TrimSpace(phrase)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(phrase + "\na passphrase\na passphrase\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	savedStdin, savedReader := os.Stdin, stdinReader
	os.Stdin = r
	stdinReader = bufio.NewReader(r)
	t.Cleanup(func() {
		os.Stdin, stdinReader = savedStdin, savedReader
		r.Close()
	})

	rebuilt := filepath.Join(dir, "rebuilt.key")
	var out, errb bytes.Buffer
	if err := runSecrets([]string{"recover", "--root", rebuilt}, os.Stdin, &out, &errb); err != nil {
		t.Fatalf("recover from piped stdin: %v", err)
	}
	usePassphrase(t, "a passphrase\n")
	b, err := loadTenantRoot(rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Phrase(); got != phrase {
		t.Fatal("the recovered root does not match the phrase it was built from")
	}
}

// A symlink to a key file is followed: the target is replaced and the link
// stays, so no plaintext copy is left behind at the link's own path.
func TestWriteAtomicFollowsASymlinkToTheKey(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.key")
	if err := os.WriteFile(target, []byte("old plaintext"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	blob := []byte("sealed blob")
	if err := writeAtomic(link, blob, true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced by a regular file")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatalf("the target still holds %q", got)
	}
}
