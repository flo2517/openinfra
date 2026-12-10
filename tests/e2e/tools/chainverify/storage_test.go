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
	// The ResourceMarket offer-key vector: computed from the Go bridge's
	// MapStorageKey("ResourceMarket", "Offers", account) -- the very
	// construction whose output found the compose agent's offer on the live
	// dev chain (the derivation verified against a real on-chain record).
	// account = 5dfc43f30049623869192a6de5694b20214d10549fec3bfa6924425f3dbe99eb.
	wantTwox128ResourceMarket = "9f3cd574e058ea0205141fac4ed78ed6"
	wantTwox128Offers         = "8827c3d097bfea6950fab80a5998885b"
	wantOffersKey             = "9f3cd574e058ea0205141fac4ed78ed68827c3d097bfea6950fab80a5998885b98b6269c185c25d72f9b385d5902f3135dfc43f30049623869192a6de5694b20214d10549fec3bfa6924425f3dbe99eb"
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

func TestOffersStorageKeyMatchesGoBridgeVector(t *testing.T) {
	if got := hex.EncodeToString(twox128([]byte("ResourceMarket"))); got != wantTwox128ResourceMarket {
		t.Errorf("twox128(ResourceMarket) = %s, want %s", got, wantTwox128ResourceMarket)
	}
	if got := hex.EncodeToString(twox128([]byte("Offers"))); got != wantTwox128Offers {
		t.Errorf("twox128(Offers) = %s, want %s", got, wantTwox128Offers)
	}
	var account [32]byte
	decoded, err := hex.DecodeString("5dfc43f30049623869192a6de5694b20214d10549fec3bfa6924425f3dbe99eb")
	if err != nil {
		t.Fatalf("decode the vector's account: %v", err)
	}
	copy(account[:], decoded)
	got := hex.EncodeToString(offersStorageKey(account))
	if got != wantOffersKey {
		t.Errorf("offersStorageKey(5dfc43f3…) = %s, want %s", got, wantOffersKey)
	}
}
