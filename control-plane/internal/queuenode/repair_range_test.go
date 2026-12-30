package queuenode

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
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

// Read gives nothing below `from`, as the node does for a removed entry.
func (m missingBelow) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	if q.Sequence < m.from {
		return nil, nil
	}
	return m.RepairPeer.Read(ctx, q)
}

// expiredBelow is missingBelow for a node that removed the entries by retention: its answer says so.
type expiredBelow struct {
	RepairPeer
	from uint64
}

func (m expiredBelow) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if q.Sequence < m.from {
		return queuestore.RepairAnswer{Expired: true}, false, nil
	}
	return m.RepairPeer.Answer(ctx, q)
}

func (m expiredBelow) Read(ctx context.Context, q RepairQuery) ([]RepairBody, error) {
	if q.Sequence < m.from {
		return nil, nil
	}
	return m.RepairPeer.Read(ctx, q)
}

// notHeldToAll is a peer that answers "not held" to every question.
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
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil || top != 16 {
		t.Fatalf("top = %d, err = %v; want 16, the first later sequence held: the range decides the gap", top, err)
	}
	_, err = r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, top)
	if !errors.Is(err, ErrRepairGap) {
		t.Fatalf("range err = %v, want ErrRepairGap (sequence 1 removed, every peer says so)", err)
	}
}

// One peer that still holds the range is enough: the gap is not reported while a peer gives the range.
func TestOnePeerWithTheRangeAvoidsAGap(t *testing.T) {
	w := newRepairWorld(t, 40)
	st := newBehindStore(t)
	r := w.behind(t, st)
	ps := peersOf(w)
	r.Peers = []RepairPeer{missingBelow{ps[0], 10}, missingBelow{ps[1], 10}, missingBelow{ps[2], 10}, ps[3]}
	if _, err := r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, 40); err != nil {
		t.Fatalf("one full peer must give the range: %v", err)
	}
	if st.Tip(w.queueID, w.producerKey()) != 40 {
		t.Fatalf("tip = %d, want 40", st.Tip(w.queueID, w.producerKey()))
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

// liar answers "held" with its own hash and an empty signature, to every sequence it is asked about.
type liar struct{ RepairPeer }

func (l liar) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	a, found, err := l.RepairPeer.Answer(ctx, q)
	if err != nil || !found {
		return a, true, nil
	}
	a.EntryHash[0] ^= 1
	a.Signature = nil
	return a, true, nil
}

// One lying replica does not stop the repair. Three honest peers hold 1 to 40, 1 to 40 and 1 to 20; the liar
// claims everything. The top is 20: only the two peers at 40 and the one at 20 agree on the entries up to 20,
// and no honest vote exists for 21 to 40 with three providers.
func TestOneLyingReplicaDoesNotStopTheRepair(t *testing.T) {
	w := newRepairWorld(t, 40)
	st := newBehindStore(t)
	r := w.behind(t, st)
	ps := peersOf(w)
	r.Peers = []RepairPeer{ps[0], ps[1], missingAbove{ps[2], 20}, liar{ps[0]}}
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil {
		t.Fatal(err)
	}
	if top != 20 {
		t.Fatalf("top = %d, want 20: the liar's claim must not count", top)
	}
	if _, err := r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, top); err != nil {
		t.Fatal(err)
	}
	if st.Tip(w.queueID, w.producerKey()) != 20 {
		t.Fatalf("tip = %d, want 20 stored", st.Tip(w.queueID, w.producerKey()))
	}
}

// missingAbove is a peer that says it holds no sequence above `to`, as a peer that is behind does.
type missingAbove struct {
	RepairPeer
	to uint64
}

func (m missingAbove) Answer(ctx context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if q.Sequence > m.to {
		return queuestore.RepairAnswer{}, false, nil
	}
	return m.RepairPeer.Answer(ctx, q)
}

// sweptStore is a replica store whose bottom is removed by retention, as a real node's is after its entries are
// acked and past retention: each entry is its own segment, and only the newest one is kept.
func sweptStore(t *testing.T, w *repairWorld, con [32]byte, clock *time.Time) *queuestore.Store {
	t.Helper()
	st, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(), MaxSegmentBytes: 200,
		Retention: 24 * time.Hour, Now: func() time.Time { return *clock },
		BlockHeight: func() uint64 { return 100 },
		Consumers:   func([]byte) [][32]byte { return [][32]byte{con} }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	for _, b := range w.chain {
		if err := st.Append(b.Entry, b.Signature, b.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	for range w.chain {
		got, err := st.Receive(w.queueID, w.producerKey(), con, 10, 3)
		if err != nil {
			t.Fatal(err)
		}
		h, err := queueentry.EntryHash(got.Entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.AckVerified(w.queueID, w.producerKey(), con, got.Entry.Sequence, h); err != nil {
			t.Fatal(err)
		}
	}
	*clock = clock.Add(48 * time.Hour)
	if _, err := st.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(w.queueID, w.producerKey(), 1); !errors.Is(err, queuestore.ErrExpired) {
		t.Fatalf("setup: sequence 1 must be removed by retention, got %v", err)
	}
	return st
}

// A gap from retention is reported, not skipped, when the real stores answer "not held" below their kept entries.
func TestAGapFromRetentionIsReportedWithRealStores(t *testing.T) {
	w := newRepairWorld(t, 40)
	clock := time.Unix(1_800_000_000, 0)
	con := [32]byte{21}
	for _, p := range w.peers {
		p.store = sweptStore(t, w, con, &clock)
	}
	r := w.behind(t, newBehindStore(t))
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, 40)
	if err != nil || top != 40 {
		t.Fatalf("top = %d, err = %v; want 40: the kept entry is held", top, err)
	}
	_, err = r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, top)
	if !errors.Is(err, ErrRepairGap) {
		t.Fatalf("err = %v, want ErrRepairGap: sequence 1 was removed by retention at the peers", err)
	}
}

// An entry a normal send stored while the range was read is held: storing it again is not a failure.
func TestAnEntryStoredDuringTheReadIsNotAFailure(t *testing.T) {
	w := newRepairWorld(t, 3)
	st := newBehindStore(t)
	first := w.chain[0]
	if err := st.Append(first.Entry, first.Signature, first.Ciphertext); err != nil {
		t.Fatal(err)
	}
	r := w.behind(t, st)
	var rep RepairReport
	if err := r.storeOne(first.Entry, first.Signature, first.Ciphertext, &rep); err != nil {
		t.Fatalf("storing a held entry again: %v", err)
	}
	if rep.Stored != 0 {
		t.Fatalf("stored = %d, want 0: the entry was already held", rep.Stored)
	}
}

// the start-up walk from an empty replica meets removed entries that every peer says are removed. The walk
// reports a gap; it never takes them for the end of the chain.
func TestRemovedBottomIsAGapNotTheEnd(t *testing.T) {
	w := newRepairWorld(t, 40)
	r := w.behind(t, newBehindStore(t))
	r.Peers = wrapPeers(w, func(p RepairPeer) RepairPeer { return expiredBelow{p, 10} })
	top, err := r.FindTop(context.Background(), w.queueID, w.producerKey(), 0, RepairRoundEntries)
	if err != nil || top != 16 {
		t.Fatalf("FindTop = %d, %v; want 16, the first later sequence held (the range decides the gap)", top, err)
	}
	_, err = r.RepairRange(context.Background(), w.queueID, w.producerKey(), 1, top)
	if !errors.Is(err, ErrRepairGap) {
		t.Fatalf("range err = %v, want ErrRepairGap: sequence 1 is removed and every peer says so", err)
	}
}
