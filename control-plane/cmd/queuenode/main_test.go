package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Off by default: without --enable nothing is read and nothing is bound.
func TestDisabledByDefault(t *testing.T) {
	err := run([]string{"--chain-rpc", "http://127.0.0.1:1"}, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("want the disabled refusal, got %v", err)
	}
}

// Enabled with required flags missing: refused before anything starts.
func TestEnabledNeedsEveryFlag(t *testing.T) {
	err := run([]string{"--enable", "--chain-rpc", "http://127.0.0.1:1"}, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "missing required flags") {
		t.Fatalf("want the missing-flags refusal, got %v", err)
	}
}

// An unreadable chain refuses to start, so nothing is admitted or served on a
// guess about the chain.
func TestUnreadableChainRefusesToStart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	dir := t.TempDir()
	leases := filepath.Join(dir, "leases.txt")
	if err := writeFile(leases, "1="+strings.Repeat("ab", 32)+"\n"); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--enable", "--chain-rpc", srv.URL,
		"--store-dir", filepath.Join(dir, "store"), "--replay-dir", filepath.Join(dir, "replay"),
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("11", 32),
		"--leases-file", leases,
		"--bundle", filepath.Join(dir, "missing.json"),
	}
	err := run(args, &bytes.Buffer{}, make(chan struct{}))
	if err == nil || !strings.Contains(err.Error(), "refusing to start") {
		t.Fatalf("want a refusal to start, got %v", err)
	}
}

// Lease file: good lines parse, a bad consumer is refused.
func TestReadLeases(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.txt")
	if err := writeFile(good, "# comment\n7="+strings.Repeat("cd", 32)+"\n"); err != nil {
		t.Fatal(err)
	}
	l, err := readLeases(good)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := l.Consumer(7); !ok || c[0] != 0xcd {
		t.Fatalf("lease 7 = %v %v", c, ok)
	}
	bad := filepath.Join(dir, "bad.txt")
	if err := writeFile(bad, "7=zz\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := readLeases(bad); err == nil {
		t.Fatal("a consumer that is not 32 bytes of hex must be refused")
	}
}

func writeFile(path, s string) error {
	return os.WriteFile(path, []byte(s), 0o600)
}
