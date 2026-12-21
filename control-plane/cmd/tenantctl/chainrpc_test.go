package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestIsLoopbackEndpoint(t *testing.T) {
	cases := map[string]bool{
		"http://127.0.0.1:9944":       true,
		"http://127.1.2.3:9944":       true,
		"http://localhost:9944":       true,
		"http://[::1]:9944":           true,
		"http://blockchain-node:9944": false,
		"http://10.0.0.5:9944":        false,
		"https://rpc.example.org":     false,
	}
	for endpoint, want := range cases {
		got, err := isLoopbackEndpoint(endpoint)
		if err != nil {
			t.Fatalf("%s: %v", endpoint, err)
		}
		if got != want {
			t.Errorf("%s: loopback=%v, want %v", endpoint, got, want)
		}
	}
}

func TestCheckChainTrustAcceptsLoopbackWithoutFlag(t *testing.T) {
	var warn bytes.Buffer
	if err := checkChainTrust([]string{"http://127.0.0.1:9944"}, false, &warn); err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("loopback printed a warning: %q", warn.String())
	}
}

func TestCheckChainTrustRefusesRemoteWithoutFlag(t *testing.T) {
	var warn bytes.Buffer
	err := checkChainTrust([]string{"http://127.0.0.1:9944", "https://rpc.example.org"}, false, &warn)
	if err == nil {
		t.Fatal("a remote endpoint was accepted without --trust-rpc")
	}
	if !strings.Contains(err.Error(), "https://rpc.example.org") {
		t.Fatalf("the error does not name the endpoint: %v", err)
	}
}

func TestCheckChainTrustWarnsOnEveryRemoteWithFlag(t *testing.T) {
	var warn bytes.Buffer
	if err := checkChainTrust([]string{"http://127.0.0.1:9944", "https://rpc.example.org"}, true, &warn); err != nil {
		t.Fatalf("remote refused despite --trust-rpc: %v", err)
	}
	if !strings.Contains(warn.String(), "not verified against finalized headers") ||
		!strings.Contains(warn.String(), "https://rpc.example.org") {
		t.Fatalf("missing warning line: %q", warn.String())
	}
	if strings.Contains(warn.String(), "127.0.0.1") {
		t.Fatalf("loopback endpoint got a warning: %q", warn.String())
	}
}
