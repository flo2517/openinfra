package main

import (
	"bytes"
	"encoding/hex"
	"github.com/openinfra/network/internal/queuenode"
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

// ADR-084 Amendment 3: a peer on a non-local address is accepted by the flag parser. It is dialed over TLS
// only, and the dial refuses it without the node's TLS material (TestRemotePeerNeedsTLSMaterial).
func TestParsePeersAcceptsANonLocalAddressForTLS(t *testing.T) {
	k := hex.EncodeToString(make([]byte, 32))
	for _, addr := range []string{"10.0.0.5:9000", "example.com:9000"} {
		if _, err := parsePeers([]string{k + "=" + addr}); err != nil {
			t.Fatalf("peer %s refused by the parser: %v", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:9000", "localhost:9000", "[::1]:9000"} {
		if _, err := parsePeers([]string{k + "=" + addr}); err != nil {
			t.Fatalf("local peer %s refused: %v", addr, err)
		}
	}
}

// A peer off loopback needs the node's TLS material: without it, no plaintext dial is made.
func TestRemotePeerNeedsTLSMaterial(t *testing.T) {
	w := &repairWiring{clients: map[[32]byte]*queuenode.GRPCPeer{}}
	var p [32]byte
	if _, err := w.client(p, "10.0.0.5:9000"); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("a remote peer without TLS material was not refused: %v", err)
	}
}
