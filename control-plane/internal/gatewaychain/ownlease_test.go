package gatewaychain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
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
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return map[uint64][32]byte{7: customer, 8: customer} }}
	view, found, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if err != nil || !found {
		t.Fatalf("own view: found %v err %v", found, err)
	}
	if _, ok := view.Targets[7]; !ok || len(view.Targets) != 1 {
		t.Fatalf("want lease 7 only (lease 8 belongs to another account): %v", view.Targets)
	}
}

// One account's many leases cannot keep another account's lease out of the reads. The
// account with 65 leases and the one with a single lease are read in turn, so the single one is
// in the first refresh's view.
func TestOneAccountsLeasesDoNotKeepAnotherOut(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	big := [32]byte{0x41}
	small := [32]byte{0x42}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	for l := uint64(1); l <= 65; l++ {
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: big, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = big
	}
	facts[100] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: small, Active: true, End: 2000}
	recs.wire[100] = signedRecord(t, priv, genesis, provider, 100, "8.8.4.4:8443", 1_798_000_000)
	want[100] = small
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }, Budget: 64}
	view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if err != nil {
		t.Fatalf("own view: %v", err)
	}
	if _, ok := view.Targets[100]; !ok {
		t.Fatal("the other account's lease was not read in the first refresh")
	}
}

// A lease whose read fails keeps its last target; it is not cut at once.
func TestAFailedOwnReadKeepsTheLastTarget(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{number: 1000, found: true,
		facts:   map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Consumer: customer, Active: true, End: 2000}},
		present: map[[32]byte][32]byte{provider: present}}
	recs := fakeRecords{wire: map[uint64][]byte{7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000)}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return map[uint64][32]byte{7: customer} }}
	if _, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{}); err != nil {
		t.Fatalf("first view: %v", err)
	}
	chain.chainErr = errors.New("chain unreadable for this lease")
	view, found, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if err != nil || !found {
		t.Fatalf("second view: found %v err %v", found, err)
	}
	if _, ok := view.Targets[7]; !ok {
		t.Fatal("a lease whose read failed was cut at once; it must keep its last target")
	}
}

// A lease whose reads keep failing keeps its last target only within the gateway's 60 seconds
// : after that its route is dropped.
func TestAFailingOwnLeaseKeepsItsTargetOnlyWithinSixtySeconds(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	clock := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{number: 1000, found: true,
		facts:   map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Consumer: customer, Active: true, End: 2000}},
		present: map[[32]byte][32]byte{provider: present}}
	recs := fakeRecords{wire: map[uint64][]byte{7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000)}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return clock }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return map[uint64][32]byte{7: customer} }}
	if _, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{}); err != nil {
		t.Fatalf("first view: %v", err)
	}
	chain.chainErr = errors.New("chain unreadable")
	clock = clock.Add(30 * time.Second)
	view, _, _ := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if _, ok := view.Targets[7]; !ok {
		t.Fatal("within sixty seconds of the last clear read, the failing lease must keep its target")
	}
	clock = clock.Add(31 * time.Second) // 61 seconds since the last clear read
	view, _, _ = own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if _, ok := view.Targets[7]; ok {
		t.Fatal("after sixty seconds without a clear read, the failing lease must be dropped")
	}
}

// silentRecords answers like fakeRecords, except that the silent leases' reads never return until
// their context ends: one mailbox that hangs.
type silentRecords struct {
	fakeRecords
	silent map[uint64]bool
}

func (s silentRecords) Fetch(ctx context.Context, lease, block uint64, accept func([]byte) (uint64, bool)) ([]byte, error) {
	if s.silent[lease] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.fakeRecords.Fetch(ctx, lease, block, accept)
}

// One record that never answers costs only its own slot: the other leases of the refresh are
// still read and the silent lease is read again later without holding the others back.
func TestOneSilentRecordDoesNotCutTheOtherLeases(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	for l := uint64(1); l <= 10; l++ {
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: customer, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = customer
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: silentRecords{fakeRecords: recs, silent: map[uint64]bool{1: true}}, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }}
	view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if err != nil {
		t.Fatalf("own view: %v", err)
	}
	for l := uint64(2); l <= 10; l++ {
		if _, ok := view.Targets[l]; !ok {
			t.Fatalf("lease %d was cut by the silent record of lease 1: served %v", l, view.Targets)
		}
	}
}

// The cursor moves past the leases a refresh actually reached with a small budget, every
// lease of a large account is read within a few refreshes, none is planned and then skipped for ever.
func TestTheCursorReachesEveryOwnLeaseInTurn(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	for l := uint64(1); l <= 40; l++ {
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: customer, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = customer
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }, Budget: 8}
	seen := map[uint64]bool{}
	for i := 0; i < 5; i++ {
		view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatalf("own view %d: %v", i, err)
		}
		for l := range view.Targets {
			seen[l] = true
		}
	}
	if len(seen) != 40 {
		t.Fatalf("after 5 refreshes of 8 the cursor reached %d of 40 leases", len(seen))
	}
}

// Silent records spread over the leases cannot cut the honest ones : 256 leases, 32 of
// them silent and spread out. Within two refreshes every honest lease is served.
func TestSilentRecordsSpreadOverTheLeasesDoNotCutTheHonestOnes(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	silent := map[uint64]bool{}
	honest := 0
	for l := uint64(1); l <= 256; l++ {
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: customer, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = customer
		if l%8 == 0 {
			silent[l] = true
		} else {
			honest++
		}
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: silentRecords{fakeRecords: recs, silent: silent}, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }}
	served := map[uint64]bool{}
	for i := 0; i < 2; i++ {
		view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatalf("own view %d: %v", i, err)
		}
		for l := range view.Targets {
			served[l] = true
		}
	}
	for l := uint64(1); l <= 256; l++ {
		if !silent[l] && !served[l] {
			t.Fatalf("honest lease %d was never served in two refreshes (%d honest of %d)", l, len(served), honest)
		}
	}
}

// slowRecords is silent for the silent leases, and silent once for the slow-once leases.
type slowRecords struct {
	fakeRecords
	mu       sync.Mutex
	silent   map[uint64]bool
	slowOnce map[uint64]bool
}

func (s *slowRecords) Fetch(ctx context.Context, lease, block uint64, accept func([]byte) (uint64, bool)) ([]byte, error) {
	s.mu.Lock()
	hang := s.silent[lease]
	if s.slowOnce[lease] {
		hang = true
		delete(s.slowOnce, lease)
	}
	s.mu.Unlock()
	if hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.fakeRecords.Fetch(ctx, lease, block, accept)
}

// An honest lease that ran out of time once is read again, and is served within two refreshes
// after that, while sixteen silent leases of the same account keep running.
func TestAHonestLeaseThatTimedOutOnceIsServedAgain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	silent := map[uint64]bool{}
	for l := uint64(1); l <= 40; l++ {
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: customer, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = customer
		if l <= 16 {
			silent[l] = true
		}
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	recs2 := &slowRecords{fakeRecords: recs, silent: silent, slowOnce: map[uint64]bool{20: true}}
	src := RouteSource{Chain: chain, Records: recs2, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }}
	servedAt := []bool{}
	for i := 0; i < 8; i++ {
		view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatalf("own view %d: %v", i, err)
		}
		_, ok := view.Targets[20]
		servedAt = append(servedAt, ok)
	}
	any := false
	for _, ok := range servedAt[1:] {
		any = any || ok
	}
	if !any {
		t.Fatalf("honest lease 20 was never served after its one timeout in 8 refreshes: %v", servedAt)
	}
}

// Two accounts, each with silent leases among its honest ones: every honest lease of both is
// served within eight refreshes.
func TestSilentLeasesOfTwoAccountsDoNotKeepTheHonestOnesOut(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	a := [32]byte{0x41}
	b := [32]byte{0x42}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	silent := map[uint64]bool{}
	honest := map[uint64]bool{}
	for l := uint64(1); l <= 80; l++ {
		owner := a
		if l > 40 {
			owner = b
		}
		facts[l] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: owner, Active: true, End: 2000}
		recs.wire[l] = signedRecord(t, priv, genesis, provider, l, "8.8.8.8:8443", 1_798_000_000)
		want[l] = owner
		switch {
		case (l >= 1 && l <= 32) || (l >= 41 && l <= 72):
			silent[l] = true
		default:
			honest[l] = true
		}
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: &slowRecords{fakeRecords: recs, silent: silent}, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }}
	served := map[uint64]bool{}
	for i := 0; i < 8; i++ {
		view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatalf("own view %d: %v", i, err)
		}
		for l := range view.Targets {
			served[l] = true
		}
	}
	for l := range honest {
		if !served[l] {
			t.Fatalf("honest lease %d was never served within eight refreshes", l)
		}
	}
}

// Twelve hostile accounts, each with sixteen silent leases, and two honest accounts. The clock
// moves 13 seconds per refresh, as a real refresh does, so a kept route can really expire. Once an
// honest lease is served it stays in the view.
func TestAMovingClockKeepsEveryHonestLeaseServed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	clock := time.Unix(1_798_000_100, 0)
	facts := map[uint64]blockchainbridge.LeaseFacts{}
	recs := fakeRecords{wire: map[uint64][]byte{}}
	want := map[uint64][32]byte{}
	silent := map[uint64]bool{}
	honest := map[uint64]bool{}
	lease := uint64(0)
	for acct := 0; acct < 14; acct++ {
		owner := [32]byte{byte(0x80 + acct)}
		for i := 0; i < 16; i++ {
			lease++
			facts[lease] = blockchainbridge.LeaseFacts{Provider: provider, Consumer: owner, Active: true, End: 900_000}
			recs.wire[lease] = signedRecord(t, priv, genesis, provider, lease, "8.8.8.8:8443", 1_798_000_000)
			want[lease] = owner
			if acct < 12 {
				silent[lease] = true
			} else {
				honest[lease] = true
			}
		}
	}
	chain := &fakeRouteChain{number: 1000, found: true, facts: facts, present: map[[32]byte][32]byte{provider: present}}
	src := RouteSource{Chain: chain, Records: &slowRecords{fakeRecords: recs, silent: silent}, Genesis: genesis,
		Now: func() time.Time { return clock }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return want }}
	firstServed := map[uint64]int{}
	for refresh := 0; refresh < 8; refresh++ {
		if refresh > 0 {
			clock = clock.Add(13 * time.Second)
		}
		view, _, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
		if err != nil {
			t.Fatalf("own view %d: %v", refresh, err)
		}
		for l := range honest {
			_, ok := view.Targets[l]
			if _, seen := firstServed[l]; !seen && ok {
				firstServed[l] = refresh
			}
			if _, seen := firstServed[l]; seen && !ok {
				t.Fatalf("honest lease %d left the view at refresh %d after it was served", l, refresh)
			}
		}
	}
	for l := range honest {
		if _, ok := firstServed[l]; !ok {
			t.Fatalf("honest lease %d was never served", l)
		}
		if firstServed[l] > 5 {
			t.Fatalf("honest lease %d was first served only at refresh %d", l, firstServed[l])
		}
	}
}

// A target of an own lease carries the counter in force too: the provider is on counter 3, so the target is 3, as
// it is on the plain route.
func TestAnOwnLeaseTargetCarriesTheCounterInForce(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	customer := [32]byte{0x41}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number:    1000,
		found:     true,
		facts:     map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Consumer: customer, Active: true, End: 2000}},
		present:   map[[32]byte][32]byte{provider: present},
		rotations: map[[32]byte]uint64{provider: 3},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	own := &OwnRouteSource{Base: &src, Want: func() map[uint64][32]byte { return map[uint64][32]byte{7: customer} }}
	view, found, err := own.FinalizedView(pinnedHead(), [32]byte{}, [32]byte{})
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	got, ok := view.Targets[7]
	if !ok {
		t.Fatal("lease 7 has no target")
	}
	if got.Rotations != 3 {
		t.Fatalf("the own lease's target counter is %d, want the counter in force, 3", got.Rotations)
	}
}
