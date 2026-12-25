package queuenode

import (
	"context"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// expiredPastEnd is a peer that says "removed by retention" for every sequence past the chain's end.
type expiredPastEnd struct {
	RepairPeer
	end uint64
}

func (m expiredPastEnd) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if q.Sequence > m.end {
		return queuestore.RepairAnswer{Expired: true}, false, nil
	}
	return m.RepairPeer.Answer(ctx, q)
}

// One liar that says "expired" only past the end must not stop a start-up repair of a complete chain.
func TestOneLiarSayingExpiredPastTheEndDoesNotStopTheWalk(t *testing.T) {
	const n = 40
	w := newRepairWorld(t, n)
	st := newBehindStore(t)
	clock := time.Unix(1_800_000_000, 0)
	a := &AutoRepair{
		Store: st,
		Log:   func(string, ...any) {},
		Now:   func() time.Time { return clock },
	}
	base := w.behind(t, st)
	peers := make([]RepairPeer, 0, len(base.Peers))
	for i, p := range base.Peers {
		if i == 0 {
			p = expiredPastEnd{p, n}
		}
		peers = append(peers, p)
	}
	a.Repairer = func(queueID []byte, producer [32]byte) (*Repairer, error) {
		r := w.behind(t, st)
		r.Peers = peers
		return r, nil
	}
	a.NoteOpen(w.queueID, w.producerKey(), n)
	for rounds := 0; st.Tip(w.queueID, w.producerKey()) < n && rounds < 50; rounds++ {
		a.Step(context.Background())
		clock = clock.Add(time.Minute)
	}
	if got := st.Tip(w.queueID, w.producerKey()); got != n {
		t.Fatalf("tip = %d, want %d: one liar past the end stopped the repair", got, n)
	}
}

// The behind check sees a quorum that says "removed by retention" for the entry after its tip, so it notes the
// chain and the gap is said.
func TestHoldersVerdictReportsARemovedQuorum(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	r.Peers = wrapPeers(w, func(p RepairPeer) RepairPeer { return expiredBelow{p, 10} })
	held, absent, gone, err := r.HoldersVerdict(context.Background(), w.queueID, w.producerKey(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if held != 0 || absent < r.W || !gone {
		t.Fatalf("held %d, absent %d, gone %v: want no holders, a quorum absent and a removed answer", held, absent, gone)
	}
}
