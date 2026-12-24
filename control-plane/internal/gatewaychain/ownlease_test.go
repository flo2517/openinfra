package gatewaychain

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// An own-domain lease is read at the pinned head: it must belong to the declaring account, be
// active, and carry a record that verifies. Any other lease is left out.
func TestAnOwnLeaseNeedsTheDeclaringAccountAndAVerifiedRecord(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	other := [32]byte{0x42}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true,
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Consumer: customer, Active: true, End: 2000}, // the declaring account's
			8: {Provider: provider, Consumer: other, Active: true, End: 2000},    // someone else's
		},
		present: map[[32]byte][32]byte{provider: present},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
		8: signedRecord(t, priv, genesis, provider, 8, "8.8.4.4:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	got, err := src.OwnTargets(pinnedHead(), map[uint64][32]byte{7: customer, 8: customer})
	if err != nil {
		t.Fatalf("own targets: %v", err)
	}
	if _, ok := got[7]; !ok || len(got) != 1 {
		t.Fatalf("want lease 7 only (lease 8 belongs to another account): %v", got)
	}
}
