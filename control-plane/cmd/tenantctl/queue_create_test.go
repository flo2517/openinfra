package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The create path refuses bad input before it touches the wallet or the chain.
func TestQueueCreateRefusesBadInputBeforeWallet(t *testing.T) {
	var out bytes.Buffer
	err := runQueueCreate([]string{"--wallet", "/nonexistent", "--chain", "http://127.0.0.1:9944"}, &out)
	if err == nil || !strings.Contains(err.Error(), "missing required flags") {
		t.Fatalf("missing inputs: got %v", err)
	}
	dir := t.TempDir()
	replicas := filepath.Join(dir, "replicas.txt")
	policy := filepath.Join(dir, "policy.txt")
	os.WriteFile(replicas, []byte("zz\n"), 0o600)
	os.WriteFile(policy, []byte("replication_factor=5\nwrite_quorum=3\nretention_days=14\nmax_receives=3\n"), 0o600)
	_, _, _, err = readReplicaAndPolicy(replicas, policy)
	if err == nil || !strings.Contains(err.Error(), "--replicas-file") {
		t.Fatalf("bad replica line: got %v", err)
	}
	if _, err := queueIDBytes("abcd"); err == nil {
		t.Fatal("a short queue id must be refused")
	}
	id, err := queueIDBytes("")
	if err != nil || len(id) != 32 {
		t.Fatalf("random queue id: %v len=%d", err, len(id))
	}
}
