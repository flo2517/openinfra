package main

import (
	"strings"
	"testing"
)

// SG144: put-envelope refuses an https mailbox with no --mailbox-ca before it reads the wallet or the network.
func TestPutEnvelopeNeedsTheCAOfAnHTTPSMailbox(t *testing.T) {
	err := runPutEnvelope([]string{
		"--wallet", "no-such-wallet", "--chain", "http://127.0.0.1:1", "--mailbox", "https://mailbox.example:8443",
		"--lease-id", "1", "--envelope", "no-such-envelope",
	})
	if err == nil || !strings.Contains(err.Error(), "--mailbox-ca is required") {
		t.Fatalf("want the CA refusal, got %v", err)
	}
}
