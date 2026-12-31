package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A remote chain endpoint is refused by the policy read before the bundle is opened, for every
// command that reads the policy through chainRecoverPolicy (recover, skip, dead-letter and the quorum reads).
func TestChainRecoverPolicyRefusesRemoteEndpointBeforeReadingBundle(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-bundle.json")
	_, err := chainRecoverPolicy(missing, "http://203.0.113.7:9944", "QueueRegistry", []byte{1})
	if err == nil {
		t.Fatal("a remote chain endpoint was accepted for the policy read")
	}
	if !strings.Contains(err.Error(), "is not loopback") {
		t.Fatalf("the refusal does not name the endpoint rule: %v", err)
	}
	if strings.Contains(err.Error(), "no-such-bundle") || strings.Contains(err.Error(), "no such file") {
		t.Fatalf("the bundle was read before the endpoint was checked: %v", err)
	}
}
