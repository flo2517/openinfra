package main

import (
	"bytes"
	"encoding/hex"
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

// QG104: a repair peer on a non-local address is refused, with no option to allow it.
func TestParsePeersRefusesANonLocalAddress(t *testing.T) {
	k := hex.EncodeToString(make([]byte, 32))
	for _, addr := range []string{"10.0.0.5:9000", "example.com:9000", "0.0.0.0:9000", "[2001:db8::1]:9000"} {
		if _, err := parsePeers([]string{k + "=" + addr}); err == nil {
			t.Fatalf("peer %s was accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000"} {
		if _, err := parsePeers([]string{k + "=" + addr}); err != nil {
			t.Fatalf("local peer %s refused: %v", addr, err)
		}
	}
}
