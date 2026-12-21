package queuestore

import (
	"errors"
	"testing"
	"time"
)

// S7: a lease does not reset across a restart and becomes visible again at
// its block deadline, not before (ADR-071 §3, ADR-060 T8).

func leaseCfg(dir string, block *uint64) Config {
	c := &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.BlockHeight = func() uint64 { return *block }
	return cf
}

var consumer = [32]byte{0xC0}

func TestLeaseVisibleExactlyAtDeadline(t *testing.T) { // S7 / T8
	dir := t.TempDir()
	block := uint64(10)
	s, err := Open(leaseCfg(dir, &block))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)

	got, err := s.Receive(queueID, producer(), consumer, 5, 5) // deadline 15
	if err != nil || got.Entry.Sequence != 1 {
		t.Fatalf("first receive: %v", err)
	}
	block = 14
	if _, err := s.Receive(queueID, producer(), consumer, 5, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("at block 14 the lease must still hold, got %v", err)
	}
	block = 15
	if _, err := s.Receive(queueID, producer(), consumer, 5, 5); err != nil {
		t.Fatalf("at block 15 the lease must have expired: %v", err)
	}
}

func TestLeaseSurvivesRestartAndAckIsFinal(t *testing.T) { // S7
	dir := t.TempDir()
	block := uint64(10)
	s, _ := Open(leaseCfg(dir, &block))
	es, cts, sigs := seq(t, 1, 2, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	if _, err := s.Receive(queueID, producer(), consumer, 100, 5); err != nil { // seq 1 leased to 110
		t.Fatal(err)
	}
	if err := s.Ack(queueID, producer(), consumer, 1); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := Open(leaseCfg(dir, &block))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	// Seq 1 is acked, so it is never received again, even after its old deadline.
	block = 200
	got, err := s2.Receive(queueID, producer(), consumer, 100, 5)
	if err != nil {
		t.Fatalf("seq 2 should be available: %v", err)
	}
	if got.Entry.Sequence != 2 {
		t.Fatalf("acked seq 1 was redelivered: got %d", got.Entry.Sequence)
	}
	if _, err := s2.Receive(queueID, producer(), consumer, 100, 5); err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestLeaseNotResetByRestart(t *testing.T) {
	dir := t.TempDir()
	block := uint64(10)
	s, _ := Open(leaseCfg(dir, &block))
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	if _, err := s.Receive(queueID, producer(), consumer, 50, 5); err != nil { // leased to 60
		t.Fatal(err)
	}
	s.Close()

	s2, _ := Open(leaseCfg(dir, &block))
	defer s2.Close()
	block = 59
	if _, err := s2.Receive(queueID, producer(), consumer, 50, 5); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a restart must not reset the lease, got %v", err)
	}
}

func TestMaxReceivesSkipsPoisonMessage(t *testing.T) {
	dir := t.TempDir()
	block := uint64(0)
	s, _ := Open(leaseCfg(dir, &block))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	if _, err := s.Receive(queueID, producer(), consumer, 1, 1); err != nil {
		t.Fatal(err)
	}
	block = 5 // the lease has expired, but the receive limit is reached
	if _, err := s.Receive(queueID, producer(), consumer, 1, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a message at the receive limit must not be redelivered, got %v", err)
	}
}

func TestLeaseCallsNeedBlockSource(t *testing.T) {
	s, _ := Open(cfg(t.TempDir(), &clock{time.Unix(1, 0)}))
	defer s.Close()
	if _, err := s.Receive(queueID, producer(), consumer, 1, 1); !errors.Is(err, ErrNoBlockSource) {
		t.Fatalf("want ErrNoBlockSource, got %v", err)
	}
}
