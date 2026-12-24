package gateway

import (
	"context"
	"sort"
	"testing"
)

// replacingProber proves every lease, and on its first ProbeTarget for account fire replaces that account's
// pin the way the real prober does: by calling the hook the route builder set.
type replacingProber struct {
	hook    func(account [32]byte)
	account [32]byte
	fire    bool
}

func (r *replacingProber) Probe(context.Context, string, []byte, Challenge) error { return nil }

func (r *replacingProber) SetOnReplace(fn func(account [32]byte)) { r.hook = fn }

func (r *replacingProber) ProbeTarget(_ context.Context, t Target, _ Challenge) error {
	if r.fire && t.Account == r.account && r.hook != nil {
		r.hook(t.Account)
	}
	return nil
}

func routedLeases(b *RouteBuilder) []uint64 {
	out := b.Routed()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// A replaced pin closes every lease of that provider, and the next proof reopens them. A
// different provider's lease is not touched.
func TestAReplacedPinClosesEveryLeaseOfThatProviderUntilItsNextProof(t *testing.T) {
	provider := [32]byte{2}
	targets := map[uint64]Target{
		1: target("127.0.0.1:9001", 2),
		2: target("127.0.0.1:9002", 2),
		3: target("127.0.0.1:9003", 5),
	}
	src := &fakeView{found: true, view: viewWith(10, targets)}
	pr := &replacingProber{account: provider, fire: true}
	_, b := builderFor(t, src, pr)

	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := routedLeases(b); len(got) != 1 || got[0] != 3 {
		t.Fatalf("after the replacement only the other provider's lease may stay routed, got %v", got)
	}

	// The next proof runs with no replacement: the provider's leases are proved and routed again.
	pr.fire = false
	src.view = viewWith(11, targets)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := routedLeases(b); len(got) != 3 {
		t.Fatalf("the next proof must reopen every lease, got %v", got)
	}
}
