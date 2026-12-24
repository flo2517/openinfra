package main

import (
	"encoding/json"
	"errors"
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

// QG64: each replica line carries its own lease; a line without one is refused, and named.
func TestReplicaLineNeedsItsLease(t *testing.T) {
	entries := make([]string, 5)
	for i := range entries {
		entries[i] = `{"provider":"` + strings.Repeat("0", 63) + string(rune('1'+i)) + `","url":"127.0.0.1:1","certificate":{}}`
	}
	p := writeReplicasFile(t, `{"replicas":[`+strings.Join(entries, ",")+`]}`)
	_, err := loadReplicasFile(p)
	if err == nil || !strings.Contains(err.Error(), "replica 0") || !strings.Contains(err.Error(), "lease_id") {
		t.Fatalf("want the first line without a lease named, got %v", err)
	}
}

// fakeGenesisRPC answers chain_getBlockHash with a fixed hash.
type fakeGenesisRPC struct{ hash string }

func (f fakeGenesisRPC) Call(method string, _ ...any) (json.RawMessage, error) {
	if method != "chain_getBlockHash" {
		return nil, errors.New("unexpected method " + method)
	}
	return json.Marshal(f.hash)
}

// QG69: the chain the endpoint serves must have the genesis the command was given.
func TestRPCGenesisMustMatchTheFlag(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = 0xaa
	}
	if err := checkRPCGenesis(fakeGenesisRPC{hash: "0x" + strings.Repeat("aa", 32)}, want); err != nil {
		t.Fatalf("the matching genesis was refused: %v", err)
	}
	if err := checkRPCGenesis(fakeGenesisRPC{hash: "0x" + strings.Repeat("bb", 32)}, want); err == nil {
		t.Fatal("a different chain must be refused")
	}
}
