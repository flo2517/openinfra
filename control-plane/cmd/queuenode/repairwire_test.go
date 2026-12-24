package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParsePeersNeedsProviderAndAddress(t *testing.T) {
	good, err := parsePeers([]string{strings.Repeat("ab", 32) + "=127.0.0.1:9001"})
	if err != nil || len(good) != 1 {
		t.Fatalf("parsePeers good: %v %v", good, err)
	}
	for _, bad := range []string{"no-equals", strings.Repeat("ab", 32) + "=", "zz=127.0.0.1:1"} {
		if _, err := parsePeers([]string{bad}); err == nil {
			t.Fatalf("parsePeers accepted %q", bad)
		}
	}
}

// A repair for a queue with no owner bundle is refused before any peer is called.
func TestRepairCommandRefusesWithoutFlags(t *testing.T) {
	err := runRepair([]string{"--chain-rpc", "http://127.0.0.1:1"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "missing required flags") {
		t.Fatalf("want the missing-flags refusal, got %v", err)
	}
}
