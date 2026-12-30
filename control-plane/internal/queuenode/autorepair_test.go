package queuenode

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// autoFixture is a behind replica with an empty store, repairing from a world of three peers.
func autoFixture(t *testing.T, n int) (*repairWorld, *AutoRepair, *[]string) {
	t.Helper()
	w := newRepairWorld(t, n)
	store := newBehindStore(t)
	var logs []string
	clock := time.Unix(1_800_000_000, 0)
	a := &AutoRepair{
		Store: store,
		Log:   func(format string, args ...any) { logs = append(logs, format) },
		Now:   func() time.Time { return clock },
	}
	a.Repairer = func(queueID []byte, producer [32]byte) (*Repairer, error) {
		return w.behind(t, store), nil
	}
	return w, a, &logs
}

func TestAutoRepairCatchesUpWhenNoted(t *testing.T) {
	w, a, _ := autoFixture(t, 3)
	a.Note(w.queueID, w.producerKey(), 3)
	if a.Pending() != 1 {
		t.Fatal("noted chain not pending")
	}
	a.Step(context.Background())
	if a.Pending() != 0 {
		t.Fatal("repaired chain still pending")
	}
	if a.Store.Tip(w.queueID, w.producerKey()) != 3 {
		t.Fatalf("tip %d after auto repair, want 3", a.Store.Tip(w.queueID, w.producerKey()))
	}
}

func TestAutoRepairReportsAForkOnceAndNeverRetries(t *testing.T) {
	w, a, logs := autoFixture(t, 3)
	// Seed the behind store with a forked entry 1, so the quorum's entry 1 conflicts.
	orig := w.chain[0].Entry
	fork := orig
	fork.Group = []byte("forked")
	ct := []byte("forked-body")
	fork.CiphertextHash = sha256Of(ct)
	core, _ := queueentry.CoreBytes(fork)
	sig, _ := w.producer.Sign(appendContext, core)
	if err := a.Store.Append(fork, sig, ct); err != nil {
		t.Fatal(err)
	}
	a.Note(w.queueID, w.producerKey(), 3)
	a.Step(context.Background())
	if a.Pending() != 0 {
		t.Fatal("a forked chain stayed pending")
	}
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "FORK") {
			found = true
		}
	}
	if !found {
		t.Fatal("fork not reported")
	}
	// A later refusal for the same chain is ignored: a fork is final for this replica.
	a.Note(w.queueID, w.producerKey(), 4)
	if a.Pending() != 0 {
		t.Fatal("a forked chain was queued again")
	}
	rej, _ := a.Store.Rejections(w.queueID, w.producerKey())
	if len(rej) == 0 {
		t.Fatal("fork not kept on disk")
	}
}

func TestAutoRepairBacksOffAndGivesUp(t *testing.T) {
	w, a, _ := autoFixture(t, 2)
	for _, p := range w.peers {
		p.down = true
	}
	a.Note(w.queueID, w.producerKey(), 2)
	clock := time.Unix(1_800_000_000, 0)
	a.Now = func() time.Time { return clock }
	for i := 0; i < RepairMaxAttempts; i++ {
		a.Step(context.Background())
		clock = clock.Add(repairBackoffCeiling)
	}
	if a.Pending() != 0 {
		t.Fatal("a chain that never repairs was retried forever")
	}
	if a.Store.Tip(w.queueID, w.producerKey()) != 0 {
		t.Fatal("entries stored without a quorum")
	}
}

func TestAutoRepairWaitsBeforeItsNextAttempt(t *testing.T) {
	w, a, _ := autoFixture(t, 2)
	for _, p := range w.peers {
		p.down = true
	}
	a.Note(w.queueID, w.producerKey(), 2)
	a.Step(context.Background())
	// Not due yet: the second step is a no-op until the backoff passes.
	for _, p := range w.peers {
		p.down = false
	}
	a.Step(context.Background())
	if a.Store.Tip(w.queueID, w.producerKey()) != 0 {
		t.Fatal("retried before its backoff")
	}
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

// QG97: signals and rounds run at the same moment; run under -race. A signal raised during a round
// must still be repaired after it.
func TestAutoRepairKeepsASignalRaisedDuringARound(t *testing.T) {
	w, a, _ := autoFixture(t, 4)
	a.Note(w.queueID, w.producerKey(), 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			a.Note(w.queueID, w.producerKey(), uint64(2+i%3))
		}
	}()
	for i := 0; i < 20; i++ {
		a.Step(context.Background())
	}
	<-done
	a.Note(w.queueID, w.producerKey(), 4)
	for i := 0; i < 10 && a.Pending() > 0; i++ {
		a.Step(context.Background())
	}
	if a.Store.Tip(w.queueID, w.producerKey()) < 4 {
		t.Fatalf("tip %d: a signal for 4 was dropped", a.Store.Tip(w.queueID, w.producerKey()))
	}
}

// QG84: when no quorum holds a sequence (removed by retention everywhere), the repair stops for
// good and says why: it is not retried, and it is not taken for a hole.
func TestAutoRepairStopsForGoodWhenNoQuorumHoldsTheSequence(t *testing.T) {
	w, a, logs := autoFixture(t, 3)
	// The peers hold nothing: they answer "not held", not "unreachable".
	for _, p := range w.peers {
		p.store = newBehindStore(t)
	}
	a.Note(w.queueID, w.producerKey(), 2)
	a.Step(context.Background())
	if a.Pending() != 0 {
		t.Fatal("a sequence no quorum holds stayed queued for retries")
	}
	found := false
	for _, l := range *logs {
		if strings.Contains(l, "no quorum holds it") {
			found = true
		}
	}
	if !found {
		t.Fatal("the stop was not reported")
	}
}

// QG107: a start-up walk is not cut at the first round's end. With 70 entries held by the peers and a
// walk started at tip 0 + 64, the replica must reach 70 and stop only when nothing is held past it.
func TestStartupWalkContinuesPastOneRound(t *testing.T) {
	w, a, logs := autoFixture(t, 70)
	a.NoteOpen(w.queueID, w.producerKey(), RepairRoundEntries)
	for i := 0; i < 10 && a.Pending() > 0; i++ {
		a.Step(context.Background())
	}
	if got := a.Store.Tip(w.queueID, w.producerKey()); got != 70 {
		t.Fatalf("tip %d after the start-up walk, want 70", got)
	}
	if a.Pending() != 0 {
		t.Fatal("walk still pending after the chain ended")
	}
	ended := false
	for _, l := range *logs {
		if strings.Contains(l, "no quorum holds it") {
			ended = true
		}
	}
	if !ended {
		t.Fatal("the walk did not end on not held")
	}
}

// QG135: a probe that finds a quorum ahead of a quiet replica starts a walk that goes on to the end of the
// chain, not one entry per period: a replica 100 entries behind is caught up by one notice.
func TestNoteBehindWalksAGapInOneCall(t *testing.T) {
	w, a, _ := autoFixture(t, 100)
	a.NoteBehind(w.queueID, w.producerKey(), 0)
	for i := 0; i < 10 && a.Pending() > 0; i++ {
		a.Step(context.Background())
	}
	if got := a.Store.Tip(w.queueID, w.producerKey()); got != 100 {
		t.Fatalf("tip %d after one notice for a 100-entry gap, want 100", got)
	}
}
