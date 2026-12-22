package queuestore

import (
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
	if err := ackAt(t, s, queueID, producer(), other, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.DeadLetterAck(queueID, producer(), other, 1, right); err == nil {
		t.Fatal("a dead-letter after an ack must be refused")
	}
}

// QA3b: a dead-letter needs the hash of the stored entry, not a lease. The
// hash is the proof; a wrong hash is refused, the right one is accepted.
func TestDeadLetterAckNeedsTheRightHashNotALease(t *testing.T) {
	dir := t.TempDir()
	block := uint64(0)
	s, _ := Open(leaseCfg(dir, &block))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	stored, _ := s.Get(queueID, producer(), 1)
	right, _ := queueentry.EntryHash(stored.Entry)
	var wrong [32]byte
	wrong[0] = right[0] ^ 0xff
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, wrong); err == nil {
		t.Fatal("a wrong hash must be refused even without a lease")
	}
	if err := s.DeadLetterAck(queueID, producer(), consumer, 1, right); err != nil {
		t.Fatalf("the right hash must dead-letter without a lease: %v", err)
	}
	if dl := s.DeadLetters(queueID, producer(), consumer); len(dl) != 1 {
		t.Fatalf("want one dead letter, got %v", dl)
	}
}

// QA3b: AckVerified acknowledges with the hash and no lease; a wrong hash is
// refused, a repeat is idempotent, and a dead-lettered sequence is refused.
func TestAckVerifiedNeedsTheHashNotALease(t *testing.T) {
	dir := t.TempDir()
	block := uint64(0)
	s, _ := Open(leaseCfg(dir, &block))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	stored, _ := s.Get(queueID, producer(), 1)
	right, _ := queueentry.EntryHash(stored.Entry)
	var wrong [32]byte
	wrong[0] = right[0] ^ 0xff

	if err := s.AckVerified(queueID, producer(), consumer, 1, wrong); err == nil {
		t.Fatal("a wrong hash must be refused")
	}
	if err := s.AckVerified(queueID, producer(), consumer, 1, right); err != nil {
		t.Fatalf("the right hash must ack without a lease: %v", err)
	}
	if err := s.AckVerified(queueID, producer(), consumer, 1, right); err != nil {
		t.Fatalf("a repeated ack is idempotent: %v", err)
	}
	other := [32]byte{0xC2}
	if err := s.AckVerified(queueID, producer(), other, 1, right); err != nil {
		t.Fatal(err)
	}
	if err := s.DeadLetterAck(queueID, producer(), other, 1, right); err == nil {
		t.Fatal("a dead-letter after an ack must be refused")
	}
	dl := [32]byte{0xC3}
	if err := s.DeadLetterAck(queueID, producer(), dl, 1, right); err != nil {
		t.Fatal(err)
	}
	if err := s.AckVerified(queueID, producer(), dl, 1, right); err == nil {
		t.Fatal("an ack after a dead-letter must be refused")
	}
	if err := s.AckVerified(queueID, producer(), consumer, 99, right); err == nil {
		t.Fatal("an ack of a sequence not in the chain must be refused")
	}
}
