package gatewaychain

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// A mailbox outage keeps a route whose record is still inside its own lifetime, and it opens
// nothing new: a lease with no record yet gets no route while the mailboxes are down.
func TestAMailboxOutageKeepsAHeldRouteAndOpensNothingNew(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	signedAt := uint64(1_798_000_090)
	clock := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7, 8},
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Active: true, End: 2000},
			8: {Provider: provider, Active: true, End: 2000},
		},
		present: map[[32]byte][32]byte{provider: present},
	}
	recs := &fakeRecords{wire: map[uint64][]byte{7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", signedAt)}}
	src := &RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return clock }}

	view, _, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	if got := view.Targets[7].Endpoint; got != "8.8.8.8:8443" {
		t.Fatalf("before the outage lease 7 is served %q, want 8.8.8.8:8443", got)
	}

	// The mailboxes go down: no record can be read for any lease. Lease 7 keeps its route
	// while its record lives; lease 8 never had one, so it gets none.
	recs.wire = map[uint64][]byte{}
	clock = clock.Add(60 * time.Second)
	view, _, err = src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	if got := view.Targets[7].Endpoint; got != "8.8.8.8:8443" {
		t.Fatalf("during the outage lease 7 is served %q, want the held 8.8.8.8:8443", got)
	}
	if _, ok := view.Targets[8]; ok {
		t.Fatal("during the outage a lease with no record was routed")
	}

	// Once the record's own lifetime has run, the held route ends too.
	clock = time.Unix(int64(signedAt)+3600, 0)
	view, _, err = src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := view.Targets[7]; ok {
		t.Fatal("after the record's lifetime, a held route is still served during the outage")
	}
}
