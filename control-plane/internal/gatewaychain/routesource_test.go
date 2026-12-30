package gatewaychain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/gateway"
)

type fakeRouteChain struct {
	number     uint64
	leases     []uint64
	found      bool
	facts      map[uint64]blockchainbridge.LeaseFacts
	present    map[[32]byte][32]byte
	rotations  map[[32]byte]uint64
	chainErr   error
	headNumErr error
}

func (f *fakeRouteChain) ReplicaLeasesAt(context.Context, string, [32]byte, [32]byte) ([]uint64, bool, error) {
	return f.leases, f.found, f.chainErr
}

func (f *fakeRouteChain) FinalizedLeaseFactsAt(_ context.Context, _ string, lease uint64) (blockchainbridge.LeaseFacts, bool, error) {
	l, ok := f.facts[lease]
	return l, ok, f.chainErr
}

// RotationsAt answers the counter the fixture gives the account; an account not listed has counter 0.
func (f *fakeRouteChain) RotationsAt(_ context.Context, _ string, account [32]byte) (uint64, error) {
	return f.rotations[account], nil
}

func (f *fakeRouteChain) PresentKeyAt(_ context.Context, _ string, account [32]byte) ([32]byte, error) {
	if k, ok := f.present[account]; ok {
		return k, nil
	}
	return account, nil
}

func (f *fakeRouteChain) HeaderNumberAt(context.Context, string) (uint64, error) {
	return f.number, f.headNumErr
}

// ChainTimeAt is the chain's clock for these tests: the test clock's now, so a view is never stale.
func (f *fakeRouteChain) ChainTimeAt(context.Context, string) (time.Time, error) {
	return time.Unix(1_700_000_000, 0), nil
}

type fakeRecords struct {
	wire map[uint64][]byte
}

func (f fakeRecords) Fetch(_ context.Context, lease, _ uint64, accept func([]byte) (uint64, bool)) ([]byte, error) {
	if w, ok := f.wire[lease]; ok && (accept == nil || func() bool { _, v := accept(w); return v }()) {
		return w, nil
	}
	return nil, errors.New("no record")
}

const testHead = "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func pinnedHead() context.Context {
	return gateway.WithFinalizedHead(context.Background(), testHead)
}

func signedRecord(t *testing.T, priv ed25519.PrivateKey, genesis, provider [32]byte, lease uint64, hostPort string, signedAt uint64) []byte {
	t.Helper()
	wire, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: lease, Provider: provider, Port: 8443,
		KeyFingerprint: [32]byte{0x0F}, SignedAt: signedAt, Lifetime: 3600, HostPort: hostPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestARouteComesFromTheSignedRecordOfEachLiveLease(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7, 8, 9},
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Active: true, End: 2000},
			8: {Provider: provider, Active: false, End: 2000}, // not Active: no route
			9: {Provider: provider, Active: true, End: 900},   // ended before this head: no route
		},
		present: map[[32]byte][32]byte{provider: present},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	view, found, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	if len(view.Targets) != 1 {
		t.Fatalf("%d targets, want 1 (lease 7 only)", len(view.Targets))
	}
	got := view.Targets[7]
	if got.Endpoint != "8.8.8.8:8443" || got.Account != provider || got.Genesis != genesis {
		t.Fatalf("target %+v", got)
	}
	if view.Number != 1000 {
		t.Fatalf("number %d", view.Number)
	}
}

func TestALeaseWithoutAVerifiedRecordGetsNoRoute(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var wrong [32]byte
	copy(wrong[:], other)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7, 8},
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Active: true, End: 2000},
			8: {Provider: provider, Active: true, End: 2000},
		},
		present: map[[32]byte][32]byte{provider: wrong},
	}
	// Lease 7's record is signed by the old key; lease 8 has no record at all.
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return time.Unix(1_798_000_100, 0) }}
	view, found, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	if len(view.Targets) != 0 {
		t.Fatalf("a lease without a verified record was routed: %+v", view.Targets)
	}
}

func TestAPrivateAddressIsNotRoutedUnlessLoopbackIsAllowed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7},
		facts:   map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Active: true, End: 2000}},
		present: map[[32]byte][32]byte{provider: present},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "10.0.0.5:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return time.Unix(1_798_000_100, 0) }}
	view, _, _ := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if len(view.Targets) != 0 {
		t.Fatal("a private address was routed")
	}
}

func TestAnUnknownGroupAndAChainFailureAreReported(t *testing.T) {
	src := RouteSource{Chain: &fakeRouteChain{found: false}, Records: fakeRecords{}, Genesis: [32]byte{1}}
	if _, found, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5}); found || err != nil {
		t.Fatalf("unknown group: found %v err %v", found, err)
	}
	src = RouteSource{Chain: &fakeRouteChain{chainErr: errors.New("chain unavailable")}, Records: fakeRecords{}, Genesis: [32]byte{1}}
	if _, _, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5}); err == nil {
		t.Fatal("a chain failure was not reported")
	}
}

func TestWithoutAPinnedHeadTheSourceRefuses(t *testing.T) {
	src := RouteSource{Chain: &fakeRouteChain{found: true}, Records: fakeRecords{}, Genesis: [32]byte{1}}
	if _, _, err := src.FinalizedView(context.Background(), [32]byte{6}, [32]byte{5}); !errors.Is(err, ErrNoPinnedHead) {
		t.Fatalf("err %v, want ErrNoPinnedHead", err)
	}
}

// seqRecords serves its wires in order, one per read.
type seqRecords struct{ wires [][]byte }

func (s *seqRecords) Fetch(_ context.Context, _, _ uint64, accept func([]byte) (uint64, bool)) ([]byte, error) {
	w := s.wires[0]
	if len(s.wires) > 1 {
		s.wires = s.wires[1:]
	}
	if _, ok := accept(w); accept != nil && !ok {
		return nil, errors.New("refused")
	}
	return w, nil
}

// GC17: an older record under the same key, served after a newer one, does not replace it.
func TestAnOlderRecordDoesNotReplaceANewerKeptOne(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7},
		facts:   map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Active: true, End: 2000}},
		present: map[[32]byte][32]byte{provider: present},
	}
	newer := signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_090)
	older := signedRecord(t, priv, genesis, provider, 7, "8.8.4.4:8443", 1_798_000_050)
	recs := &seqRecords{wires: [][]byte{newer, older}}
	src := &RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	if _, _, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5}); err != nil {
		t.Fatal(err)
	}
	view, _, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	if got := view.Targets[7].Endpoint; got != "8.8.8.8:8443" {
		t.Fatalf("served %q after an older record arrived; want the newer 8.8.8.8:8443", got)
	}
}

// After a key rotation (ADR-049 Amendment 6) the chain names a new present key. A record
// signed by the new key routes; the same lease's record signed by the replaced key does not.
func TestAfterARotationOnlyTheNewKeysRecordRoutes(t *testing.T) {
	_, oldPriv, _ := ed25519.GenerateKey(nil)
	newPub, newPriv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var newKey [32]byte
	copy(newKey[:], newPub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7, 8},
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Active: true, End: 2000},
			8: {Provider: provider, Active: true, End: 2000},
		},
		present: map[[32]byte][32]byte{provider: newKey},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, newPriv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
		8: signedRecord(t, oldPriv, genesis, provider, 8, "9.9.9.9:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	view, found, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	if _, ok := view.Targets[7]; !ok {
		t.Fatalf("the new key's record did not route after the rotation")
	}
	if _, ok := view.Targets[8]; ok {
		t.Fatalf("a record signed by the replaced key routed after the rotation")
	}
}

// A version 2 record carries the container port; the route target takes P and C from it.
func TestTheTargetTakesTheContainerPortFromAVersion2Record(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7},
		facts:   map[uint64]blockchainbridge.LeaseFacts{7: {Provider: provider, Active: true, End: 2000}},
		present: map[[32]byte][32]byte{provider: present},
	}
	wire, err := gateway.SignLeaseRecord(priv, gateway.LeaseRecord{
		Genesis: genesis, LeaseID: 7, Provider: provider, Port: 8443, ContainerPort: 443,
		KeyFingerprint: [32]byte{0x0F}, SignedAt: 1_798_000_000, Lifetime: 3600, HostPort: "8.8.8.8:8443",
	})
	if err != nil {
		t.Fatal(err)
	}
	src := RouteSource{Chain: chain, Records: fakeRecords{wire: map[uint64][]byte{7: wire}}, Genesis: genesis, Now: func() time.Time { return now }}
	view, _, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := view.Targets[7]
	if !ok {
		t.Fatal("no target for lease 7")
	}
	if got.Port != 8443 || got.ContainerPort != 443 || got.Endpoint != "8.8.8.8:8443" {
		t.Fatalf("target %+v: want P 8443, C 443", got)
	}
}

// The counter read with the key reaches the target, so a statement is checked against the counter in force.
func TestTheTargetCarriesTheCounterInForce(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	genesis := [32]byte{0x6e}
	provider := [32]byte{0x40}
	var present [32]byte
	copy(present[:], pub)
	now := time.Unix(1_798_000_100, 0)
	chain := &fakeRouteChain{
		number: 1000, found: true, leases: []uint64{7},
		facts: map[uint64]blockchainbridge.LeaseFacts{
			7: {Provider: provider, Active: true, End: 2000},
		},
		present:   map[[32]byte][32]byte{provider: present},
		rotations: map[[32]byte]uint64{provider: 3},
	}
	recs := fakeRecords{wire: map[uint64][]byte{
		7: signedRecord(t, priv, genesis, provider, 7, "8.8.8.8:8443", 1_798_000_000),
	}}
	src := RouteSource{Chain: chain, Records: recs, Genesis: genesis, Now: func() time.Time { return now }}
	view, found, err := src.FinalizedView(pinnedHead(), [32]byte{6}, [32]byte{5})
	if err != nil || !found {
		t.Fatalf("found %v err %v", found, err)
	}
	got, ok := view.Targets[7]
	if !ok {
		t.Fatal("lease 7 has no target")
	}
	if got.Rotations != 3 {
		t.Fatalf("the target's counter is %d, want the counter in force, 3", got.Rotations)
	}
}
