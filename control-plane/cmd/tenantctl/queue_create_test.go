package main

import (
	"bytes"
	"strings"
	"testing"
)

// The create path refuses bad input before it touches the wallet or the chain.
func TestQueueCreateRefusesBadInputBeforeWallet(t *testing.T) {
	var out bytes.Buffer
	err := runQueueCreate([]string{"--wallet", "/nonexistent", "--chain", "http://127.0.0.1:9944"}, &out)
	if err == nil || !strings.Contains(err.Error(), "missing required flags") {
		t.Fatalf("missing hashes: got %v", err)
	}
	err = runQueueCreate([]string{"--wallet", "/nonexistent", "--chain", "http://127.0.0.1:9944",
		"--replica-set-commitment-hex", "zz", "--policy-hash-hex", strings.Repeat("22", 32)}, &out)
	if err == nil || !strings.Contains(err.Error(), "--replica-set-commitment-hex") {
		t.Fatalf("bad hex: got %v", err)
	}
	if _, err := queueIDBytes("abcd"); err == nil {
		t.Fatal("a short queue id must be refused")
	}
	id, err := queueIDBytes("")
	if err != nil || len(id) != 32 {
		t.Fatalf("random queue id: %v len=%d", err, len(id))
	}
}
