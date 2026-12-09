// Golden vectors for the storage-key derivation, pinned against agent-chain's
// cross-language test constants (provider-agent/crates/agent-chain/src/codec.rs
// -- the GO_* constants there were generated from the Go bridge's own
// functions and re-verified by the slice 1 review, PR #273). If this tool's
// keys ever drift from the bridge's / the Agent's, these fail before a wrong
// key can be read against a live chain.
package main

import (
	"encoding/hex"
	"testing"
)

// From codec.rs: GO_TWOX128_DEPLOY_CONFIRMATIONS and
// GO_DEPLOY_CONFIRMATIONS_STORAGE_KEY_7 (codec.rs's test module).
const (
	wantTwox128DeployConfirmations = "8dc7f022ebd8b4ac506e7cc206ca7bc6"
	wantDeployConfirmationsKey7    = "4214f4b7aac0525ecca0973cf29156d48dc7f022ebd8b4ac506e7cc206ca7bc6a5e47192376d46472707aad6430c235b0700000000000000"
	// From codec.rs: GO_TWOX128_SCHEDULING -- the pallet-name half of the key.
	wantTwox128Scheduling = "4214f4b7aac0525ecca0973cf29156d4"
)

func TestTwox128MatchesGoBridgeVectors(t *testing.T) {
	if got := hex.EncodeToString(twox128([]byte("DeployConfirmations"))); got != wantTwox128DeployConfirmations {
		t.Errorf("twox128(DeployConfirmations) = %s, want %s", got, wantTwox128DeployConfirmations)
	}
	if got := hex.EncodeToString(twox128([]byte("Scheduling"))); got != wantTwox128Scheduling {
		t.Errorf("twox128(Scheduling) = %s, want %s", got, wantTwox128Scheduling)
	}
}

func TestDeployConfirmationsStorageKeyMatchesGoBridgeVector(t *testing.T) {
	got := hex.EncodeToString(deployConfirmationsStorageKey(7))
	if got != wantDeployConfirmationsKey7 {
		t.Errorf("deployConfirmationsStorageKey(7) = %s, want %s", got, wantDeployConfirmationsKey7)
	}
}
