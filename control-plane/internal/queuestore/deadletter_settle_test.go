package queuestore

import (
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// ADR-060 Amendment 7: a dead letter is settled for one consumer only. The
// consumer that dead-lettered sequence 1 leaves the other consumer's view of
// the same sequence untouched: it can still receive and acknowledge it.
func TestDeadLetterSettleDoesNotAffectAnotherConsumer(t *testing.T) {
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

	// The first consumer dead-letters and settles sequence 1.
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, hash); err != nil {
		t.Fatalf("the dead-letter settle must be accepted: %v", err)
	}
	if got := s.DeadLetters(queueID, producer(), consumer); len(got) != 1 || got[0] != 1 {
		t.Fatalf("the settling consumer must list sequence 1 as dead, got %v", got)
	}
	if got := s.DeadLetters(queueID, producer(), other); len(got) != 0 {
		t.Fatalf("another consumer must not see the dead letter, got %v", got)
	}
	// The other consumer can still receive the sequence and acknowledge it.
	if _, err := s.Receive(queueID, producer(), other, 10, 5); err != nil {
		t.Fatalf("another consumer must still receive sequence 1: %v", err)
	}
	if err := ackAt(t, s, queueID, producer(), other, 1); err != nil {
		t.Fatalf("another consumer must still acknowledge sequence 1: %v", err)
	}
}
