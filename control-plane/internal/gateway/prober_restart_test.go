package gateway

import (
	"context"
	"testing"
	"time"
)

// A replica that answered recently is retried every ~5 s for two minutes after
// its first failure, then the growing back-off starts (restart note, ADR-069
// Amendment 1). The gateway is the only side that changes; the Agent is unchanged.
func TestRecentlyHealthyReplicaIsRetriedFastThenBacksOff(t *testing.T) {
	cur := time.Unix(2_000_000, 0)
	now := func() time.Time { return cur }
	p := NewProber(now, true, OwnSet{})
	p.SetTransport(testTransport(t))
	const ep = "127.0.0.1:1" // nothing listens: every probe fails
	t0 := cur
	p.lastOK[ep] = t0.Add(-time.Minute) // answered a minute ago

	c := Challenge{Address: ep}
	sawFast := false
	for i := 0; i < 80; i++ {
		_ = p.Probe(context.Background(), ep, []byte("k"), c)
		b := p.state[ep]
		gap := b.next.Sub(cur)
		if cur.Sub(t0) < FastRetryWindow {
			if gap < 4*time.Second || gap > 6*time.Second {
				t.Fatalf("inside the fast window at %v the retry gap is %v, want about 5 s", cur.Sub(t0), gap)
			}
			sawFast = true
		} else {
			if gap != time.Second {
				t.Fatalf("after the fast window at %v the first slow back-off is %v, want 1 s", cur.Sub(t0), gap)
			}
			return
		}
		cur = b.next
	}
	if !sawFast {
		t.Fatal("never entered the fast retry window")
	}
	t.Fatal("the slow back-off never started")
}

// A replica that never answered keeps today's back-off from its first failure.
func TestNeverHealthyReplicaKeepsTheGrowingBackoff(t *testing.T) {
	cur := time.Unix(2_000_000, 0)
	p := NewProber(func() time.Time { return cur }, true, OwnSet{})
	p.SetTransport(testTransport(t))
	const ep = "127.0.0.1:1"
	_ = p.Probe(context.Background(), ep, []byte("k"), Challenge{Address: ep})
	if gap := p.state[ep].next.Sub(cur); gap != time.Second {
		t.Fatalf("a never-healthy replica's first back-off is %v, want 1 s", gap)
	}
}
