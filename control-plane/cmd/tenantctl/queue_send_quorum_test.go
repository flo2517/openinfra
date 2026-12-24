package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeReplicasFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "replicas.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReplicasFileNeedsFiveEntries(t *testing.T) {
	p := writeReplicasFile(t, `{"replicas":[{"provider":"00","url":"127.0.0.1:1","certificate":{}}]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "has 1 entries, the profile needs 5") {
		t.Fatalf("want a count error, got %v", err)
	}
}

func TestReplicasFileNamesTheBadEntry(t *testing.T) {
	entries := make([]string, 5)
	for i := range entries {
		entries[i] = `{"provider":"zz","url":"127.0.0.1:1","certificate":{}}`
	}
	p := writeReplicasFile(t, `{"replicas":[`+strings.Join(entries, ",")+`]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "replica 0 provider") {
		t.Fatalf("want the first bad entry named, got %v", err)
	}
}

func TestReplicaURLMustBeHostPort(t *testing.T) {
	if err := checkReplicaURL("no-port"); err == nil {
		t.Fatal("a url without a port must be refused")
	}
	if err := checkReplicaURL("10.0.0.5:9443"); err != nil {
		t.Fatalf("host:port refused: %v", err)
	}
}
