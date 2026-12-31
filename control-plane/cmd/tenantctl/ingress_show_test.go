package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStdout runs fn and returns what it printed to standard output.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	runErr := fn()
	os.Stdout = saved
	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), runErr
}

// TestIngressShowChecksADeclarationFileOffline writes a signed declaration in the file form and checks
// that show verifies it without a chain or a mailbox, and prints its label and lease.
func TestIngressShowChecksADeclarationFileOffline(t *testing.T) {
	f := newMailboxFixture(t)
	d := f.declare(t, "shop", 1, 5000)
	body, err := encodeIngressFile(d)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "declaration.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return runIngressShow([]string{"--file", path}) })
	if err != nil {
		t.Fatalf("show refused a signed declaration: %v", err)
	}
	if !strings.Contains(out, "label:    shop") || !strings.Contains(out, "lease:    9") {
		t.Fatalf("show printed other fields:\n%s", out)
	}

	// A declaration whose label was changed after signing does not verify.
	tampered := strings.Replace(string(body), `"label": "shop"`, `"label": "evil"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error { return runIngressShow([]string{"--file", path}) }); err == nil {
		t.Fatal("show accepted a declaration whose label was changed after signing")
	}
}
