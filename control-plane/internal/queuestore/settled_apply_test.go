package queuestore

import (
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// ADR-084 Amendment 5: ApplySettled writes a state only for the entry this replica holds, only when it holds
// no state for that consumer, and never changes a state already held.
func TestApplySettledWritesOnlyTheHeldEntryAndKeepsAHeldState(t *testing.T) {
	dir := t.TempDir()
	block := uint64(0)
	s, _ := Open(leaseCfg(dir, &block))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	stored, err := s.Get(queueID, producer(), 1)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := queueentry.EntryHash(stored.Entry)
	if err != nil {
		t.Fatal(err)
	}
	other := [32]byte{0xC3}

	// Another entry's hash is refused: the state is not written.
	if _, err := s.ApplySettled(queueID, producer(), consumer, 1, [32]byte{0xEE}, false); err == nil {
		t.Fatal("a state naming another entry than the one held must be refused")
	}
	// The held entry: the acked state is written once.
	wrote, err := s.ApplySettled(queueID, producer(), consumer, 1, hash, false)
	if err != nil || !wrote {
		t.Fatalf("the agreed state for the held entry must be written: wrote=%v err=%v", wrote, err)
	}
	// A state already held is never changed: a later dead state does not replace the acked one.
	wrote, err = s.ApplySettled(queueID, producer(), consumer, 1, hash, true)
	if err != nil || wrote {
		t.Fatalf("a held state must not be replaced: wrote=%v err=%v", wrote, err)
	}
	if got := s.DeadLetters(queueID, producer(), consumer); len(got) != 0 {
		t.Fatalf("the acked state must stand, got dead letters %v", got)
	}
	// Another consumer is untouched by the first one's state.
	if got := s.DeadLetters(queueID, producer(), other); len(got) != 0 {
		t.Fatalf("another consumer must not see the state, got %v", got)
	}
	// A sequence this replica does not hold is refused.
	if _, err := s.ApplySettled(queueID, producer(), other, 9, hash, true); err == nil {
		t.Fatal("a sequence not held must be refused")
	}
}
