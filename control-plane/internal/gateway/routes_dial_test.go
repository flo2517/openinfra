package gateway

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// lockedProber is a probe fake that is safe for the concurrent probes of one refresh.
type lockedProber struct {
	mu   sync.Mutex
	fail map[string]bool
}

func (p *lockedProber) Probe(_ context.Context, endpoint string, _ []byte, _ Challenge) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail[endpoint] {
		return errors.New("the challenge failed")
	}
	return nil
}

// A route dials only the address its own proof checked: the endpoint whose challenge failed
// is never picked, however often the group is picked.
func TestTheRouteDialsOnlyTheAddressThatWasProven(t *testing.T) {
	src := &fakeView{found: true, view: viewWith(10, map[uint64]Target{
		1: target("127.0.0.1:9001", 2),
		2: target("127.0.0.1:9002", 3),
	})}
	pr := &lockedProber{fail: map[string]bool{"127.0.0.1:9002": true}}
	g, b := builderFor(t, src, pr)
	if err := b.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		ep, err := g.pick()
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if ep != "127.0.0.1:9001" {
			t.Fatalf("pick %d dialled %q: only the proven 127.0.0.1:9001 may be dialled", i, ep)
		}
	}
}
