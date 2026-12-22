package queuestore

import (
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// ADR-060 Amendment 5: the node dead-letters a sequence only for a consumer that
// holds its lease, with the hash of the entry it stores. A forged hash and a
// replay after an ack are refused.
func TestDeadLetterAckRefusesAForgedHashAndAReplay(t *testing.T) {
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
	right, err := queueentry.EntryHash(stored.Entry)
	if err != nil {
		t.Fatal(err)
	}
	var forged [32]byte
	forged[0] = right[0] ^ 0xff

	if _, err := s.Receive(queueID, producer(), consumer, 10, 5); err != nil {
		t.Fatal(err)
	}
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, forged); err == nil {
		t.Fatal("a forged entry hash must be refused")
	}
	if dl := s.DeadLetters(queueID, producer(), consumer); len(dl) != 0 {
		t.Fatalf("a refused dead-letter must move nothing, got %v", dl)
	}
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, right); err != nil {
		t.Fatalf("the right hash must dead-letter: %v", err)
	}
	if dl := s.DeadLetters(queueID, producer(), consumer); len(dl) != 1 || dl[0] != 1 {
		t.Fatalf("want dead letter [1], got %v", dl)
	}
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, right); err != nil {
		t.Fatalf("repeating the same dead-letter is idempotent: %v", err)
	}

	// Another consumer acks sequence 1; replaying a dead-letter for that
	// consumer after its ack must be refused, so the ack stays final.
	other := [32]byte{0xC1}
	if _, err := s.Receive(queueID, producer(), other, 10, 5); err != nil {
		t.Fatal(err)
	}
	if err := s.Ack(queueID, producer(), other, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.DeadLetterAck(queueID, producer(), other, 1, right); err == nil {
		t.Fatal("a dead-letter after an ack must be refused")
	}
}

// A consumer without a lease cannot dead-letter anything.
func TestDeadLetterAckNeedsALease(t *testing.T) {
	dir := t.TempDir()
	block := uint64(0)
	s, _ := Open(leaseCfg(dir, &block))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	stored, _ := s.Get(queueID, producer(), 1)
	right, _ := queueentry.EntryHash(stored.Entry)
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, right); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("a dead-letter without a lease must be refused, got %v", err)
	}
}
