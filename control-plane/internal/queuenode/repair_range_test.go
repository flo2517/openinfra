package queuenode

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

// missingBelow is a peer that says it holds no sequence below `from`, as a peer does after retention.
type missingBelow struct {
	RepairPeer
	from uint64
}

func (m missingBelow) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if q.Sequence < m.from {
		return queuestore.RepairAnswer{}, false, nil
	}
	return m.RepairPeer.Answer(ctx, q)
}

// notHeldToAll is a peer that answers "not held" to every question (QG148 test case).
type notHeldToAll struct{ RepairPeer }

func (notHeldToAll) Answer(context.Context, RepairQuery) (queuestore.RepairAnswer, bool, error) {
	return queuestore.RepairAnswer{}, false, nil
}

func wrapPeers(w *repairWorld, wrap func(RepairPeer) RepairPeer) []RepairPeer {
	var out []RepairPeer
	for _, p := range peersOf(w) {
		out = append(out, wrap(p))
	}
	return out
}

func TestFindTopGallopsToTheEndAndRangeRepairFillsTheGap(t *testing.T) {
	w := newRepairWorld(t, 40)
	st := newBehindStore(t)
	r := w.behind(t, st)
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil {
		t.Fatal(err)
	}
	if top != 40 {
		t.Fatalf("top = %d, want 40 (the chain's end)", top)
	}
	rep, err := r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, top)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Stored != 40 || st.Tip(w.queueID, w.producerKey()) != 40 {
		t.Fatalf("stored %d, tip %d; want 40 and 40", rep.Stored, st.Tip(w.queueID, w.producerKey()))
	}
}

func TestFindTopReportsAGapInsteadOfTheEnd(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	r.Peers = wrapPeers(w, func(p RepairPeer) RepairPeer { return missingBelow{p, 10} })
	_, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if !errors.Is(err, ErrRepairGap) {
		t.Fatalf("err = %v, want ErrRepairGap (sequence 1 removed, later ones held)", err)
	}
}

func TestFindTopIsCaughtUpOnlyWhenTheFarEndAndTheNextAreNotHeld(t *testing.T) {
	w := newRepairWorld(t, 5)
	st := newBehindStore(t)
	for _, b := range w.chain {
		if err := st.Append(b.Entry, b.Signature, b.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	r := w.behind(t, st)
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 5, RepairRoundEntries)
	if err != nil || top != 5 {
		t.Fatalf("top = %d, err = %v; want 5 and no error", top, err)
	}
}

func TestFindTopSurvivesOneSilentPeer(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	w.peers[0].down = true
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil || top != 40 {
		t.Fatalf("top = %d, err = %v; want 40 with one peer silent", top, err)
	}
}

func TestFindTopSurvivesOnePeerSayingNotHeldToAll(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	ps := peersOf(w)
	r.Peers = []RepairPeer{ps[0], ps[1], ps[2], notHeldToAll{ps[3]}}
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil || top != 40 {
		t.Fatalf("top = %d, err = %v; want 40 with three holds and one not-held answer", top, err)
	}
}

func TestFindTopIsUndecidedWhenSilenceAndNotHeldLeaveNoQuorum(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	ps := peersOf(w)
	w.peers[0].down = true
	r.Peers = []RepairPeer{ps[0], ps[1], ps[2], notHeldToAll{ps[3]}}
	_, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if !errors.Is(err, ErrRepairUndecided) {
		t.Fatalf("err = %v, want ErrRepairUndecided (two holds, below the quorum of 3)", err)
	}
}

func TestFindTopIsUndecidedWithoutAQuorumAnswer(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	w.peers[0].down = true
	w.peers[1].down = true
	_, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if !errors.Is(err, ErrRepairUndecided) {
		t.Fatalf("err = %v, want ErrRepairUndecided (two of four peers silent, no quorum either way)", err)
	}
}
