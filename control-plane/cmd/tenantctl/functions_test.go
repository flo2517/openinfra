package main

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
)

func TestFunctionsRequiresThePinnedAgentKey(t *testing.T) {
	var out bytes.Buffer
	err := runFunctions([]string{"invoke", "--wallet", "w", "--agent", "10.0.0.5:9000",
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("00", 32),
		"--lease-id", "1", "--input", "x"}, &out)
	if err == nil || !strings.Contains(err.Error(), "agent-key-hex") {
		t.Fatalf("want a refusal without the pinned key, got %v", err)
	}
}

func TestSignedHeadersVerifyAgainstTheAgentRule(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	key := ed25519.NewKeyFromSeed(seed)
	var genesis, provider [32]byte
	genesis[0], provider[0] = 1, 2
	frame := callerauth.GRPCFrame([]byte("hello"))
	now := time.Unix(1_800_000_000, 0)
	h, err := callerauth.SignedHeaders(key, genesis, provider, functionsMethod, 9, 5*time.Minute, now, frame)
	if err != nil {
		t.Fatal(err)
	}
	if h[callerauth.HeaderLeaseID] != "9" || len(h[callerauth.HeaderSignature]) == 0 {
		t.Fatalf("headers incomplete: %v", h)
	}
	// Two calls draw different nonces, so a repeat is a new request.
	h2, _ := callerauth.SignedHeaders(key, genesis, provider, functionsMethod, 9, 5*time.Minute, now, frame)
	if h[callerauth.HeaderNonce] == h2[callerauth.HeaderNonce] {
		t.Fatal("nonces repeated")
	}
}
