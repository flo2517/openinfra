package queuenode

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// countingPeer counts the requests a peer receives from this replica, so a run reports what it cost.
type countingPeer struct {
	RepairPeer
	asks *atomic.Int64
}

func (c countingPeer) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	c.asks.Add(1)
	return c.RepairPeer.Answer(ctx, q)
}

func (c countingPeer) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	c.asks.Add(1)
	return c.RepairPeer.Read(ctx, q)
}

// TestCatchUpFiveThousandEntriesThroughAutoRepair drives the real repair rounds (Note, then Step) from an empty
// replica to the end of a 5,000-entry chain, with the replica's own queue limit set. It logs the rounds, the peer
// requests and the time. Sends during the run are not modelled here; that part is a measured run on a live stack.
func TestCatchUpFiveThousandEntriesThroughAutoRepair(t *testing.T) {
	runCatchUp(t, 5000, false)
}

// TestCatchUpFiveThousandWithOneLiar is the same run with one lying replica in the set.
func TestCatchUpFiveThousandWithOneLiar(t *testing.T) {
	runCatchUp(t, 5000, true)
}

func runCatchUp(t *testing.T, n int, lie bool) {
	t.Helper()
	w := newRepairWorld(t, n)
	st := newBehindStore(t)
	st.SetQueueLimit(w.queueID, 32<<20) // about 3.6 KB an entry with its signature: 5,000 need about 18 MB
	clock := time.Unix(1_800_000_000, 0)
	var asks atomic.Int64
	a := &AutoRepair{
		Store: st,
		Log:   func(string, ...any) {},
		Now:   func() time.Time { return clock },
	}
	base := w.behind(t, st)
	var wrapped []RepairPeer
	for i, p := range base.Peers {
		var rp RepairPeer = countingPeer{p, &asks}
		if lie && i == 0 {
			rp = liar{rp}
		}
		wrapped = append(wrapped, rp)
	}
	a.Repairer = func(queueID []byte, producer [32]byte) (*Repairer, error) {
		r := w.behind(t, st)
		r.Peers = wrapped
		return r, nil
	}
	a.Note(w.queueID, w.producerKey(), uint64(n))
	started := time.Now()
	rounds := 0
	for st.Tip(w.queueID, w.producerKey()) < uint64(n) && rounds < 500 {
		a.Step(context.Background())
		clock = clock.Add(time.Minute)
		rounds++
	}
	elapsed := time.Since(started)
	if got := st.Tip(w.queueID, w.producerKey()); got != uint64(n) {
		t.Fatalf("tip = %d after %d rounds, want %d", got, rounds, n)
	}
	t.Logf("catch-up of %d entries (liar %v): %d rounds, %d peer requests, %s", n, lie, rounds, asks.Load(), elapsed.Round(time.Millisecond))
}
