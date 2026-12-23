package queuestore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"
)

// ADR-084 S3: a fork is refused, the conflicting signed entry is kept durably as
// the proof, and the record survives a restart. The original entry stays.
func TestForkRecordSurvivesRestart(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)

	forkEntry := es[0]
	forkEntry.PayloadHash[0] ^= 1
	forkCT := []byte("a different sealed body")
	forkEntry.CiphertextHash = sha256Of(forkCT)
	if err := s.Append(forkEntry, sigs[0], forkCT); !errors.Is(err, ErrFork) {
		t.Fatalf("fork: want ErrFork, got %v", err)
	}
	s.Close()

	s, err = Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	recs, err := s.Rejections(queueID, producer())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("want 1 rejection after restart, got %d", len(recs))
	}
	if !bytes.Equal(recs[0].Conflict.Signature, sigs[0]) || recs[0].Conflict.Entry.CiphertextHash != forkEntry.CiphertextHash {
		t.Fatal("the proof must keep the conflicting entry's signature and ciphertext_hash")
	}
	if len(recs[0].Conflict.Ciphertext) != 0 || len(recs[0].Original.Ciphertext) != 0 {
		t.Fatal("QG21: the proof must not keep a ciphertext")
	}
	// QG23: the original entry the chain holds at that sequence is in the proof too.
	if recs[0].Original.Entry.PayloadHash != es[0].PayloadHash || !bytes.Equal(recs[0].Original.Signature, sigs[0]) {
		t.Fatal("QG23: the proof must keep the original entry and its signature")
	}
	if got, err := s.Get(queueID, producer(), 1); err != nil || got.Entry.PayloadHash == forkEntry.PayloadHash {
		t.Fatalf("the original entry must stay the stored one: %v", err)
	}
}

// A chain with no fork has no rejection record, and reading it is not an error.
func TestNoForkNoRejectionRecord(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	recs, err := s.Rejections(queueID, producer())
	if err != nil || len(recs) != 0 {
		t.Fatalf("want no rejections and no error, got %d %v", len(recs), err)
	}
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

// One conflict per producer and sequence is the proof: a second conflict at the
// same sequence is refused, counted, and not written.
func TestSecondConflictAtTheSameSequenceIsNotWritten(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	for i := 0; i < 3; i++ {
		f := es[0]
		f.PayloadHash[0] ^= byte(i + 1)
		ct := []byte{byte(i), 'x'}
		f.CiphertextHash = sha256Of(ct)
		if err := s.Append(f, sigs[0], ct); !errors.Is(err, ErrFork) {
			t.Fatalf("conflict %d: want ErrFork, got %v", i, err)
		}
	}
	recs, _ := s.Rejections(queueID, producer())
	if len(recs) != 1 {
		t.Fatalf("one record per sequence, got %d", len(recs))
	}
	if s.ForkSuppressed() != 2 {
		t.Fatalf("the two repeats must be counted, got %d", s.ForkSuppressed())
	}
}

// The total per queue is capped: past MaxForkRecordsPerQueue a conflict is
// refused but nothing more is written.
func TestRejectionRecordsAreCappedPerQueue(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	n := MaxForkRecordsPerQueue + 5
	es, cts, sigs := seq(t, 1, n, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	for i := 0; i < n; i++ {
		f := es[i]
		f.PayloadHash[0] ^= 1
		ct := []byte{byte(i), 'y'}
		f.CiphertextHash = sha256Of(ct)
		if err := s.Append(f, sigs[i], ct); !errors.Is(err, ErrFork) {
			t.Fatalf("conflict at %d: want ErrFork, got %v", i+1, err)
		}
	}
	recs, _ := s.Rejections(queueID, producer())
	if len(recs) != MaxForkRecordsPerQueue {
		t.Fatalf("records must stop at the cap %d, got %d", MaxForkRecordsPerQueue, len(recs))
	}
	if s.ForkSuppressed() != 5 {
		t.Fatalf("the five past the cap must be counted, got %d", s.ForkSuppressed())
	}
}

// QG19: the same entry signed again is not a conflict. It is refused as already
// stored, records nothing, and leaves the slot free for a real conflict.
func TestResignedSameEntryIsNotAFork(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	resigned := append([]byte(nil), sigs[0]...)
	resigned[0] ^= 1
	if err := s.Append(es[0], resigned, cts[0]); !errors.Is(err, ErrAlreadyStored) {
		t.Fatalf("the same entry signed again must be already stored, got %v", err)
	}
	if recs, _ := s.Rejections(queueID, producer()); len(recs) != 0 {
		t.Fatalf("a non-conflict must record nothing, got %d", len(recs))
	}
	fork := es[0]
	fork.PayloadHash[0] ^= 1
	ct := []byte("real conflict")
	fork.CiphertextHash = sha256Of(ct)
	if err := s.Append(fork, sigs[0], ct); !errors.Is(err, ErrFork) {
		t.Fatalf("a real conflict after a re-signed copy must still be recorded: %v", err)
	}
	if recs, _ := s.Rejections(queueID, producer()); len(recs) != 1 {
		t.Fatalf("the real conflict must be the one record, got %d", len(recs))
	}
}

// QG20: a torn tail from a crash mid-write is cut before the next record, and the
// proofs before it stay readable.
func TestTornForkRecordTailKeepsProofs(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 2, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	fork := func(i int) error {
		f := es[i]
		f.PayloadHash[0] ^= 1
		ct := []byte{byte(i), 'x'}
		f.CiphertextHash = sha256Of(ct)
		return s.Append(f, sigs[i], ct)
	}
	if err := fork(0); !errors.Is(err, ErrFork) {
		t.Fatal(err)
	}
	qh, _ := chainKey(queueID, producer())
	path := s.forkRecordPath(qh, producer())
	s.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{0, 0, 1, 0, 9, 9}) // a frame cut short by a crash
	f.Close()

	s, err = Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if recs, err := s.Rejections(queueID, producer()); err != nil || len(recs) != 1 {
		t.Fatalf("the proof before a torn tail must stay readable: %d %v", len(recs), err)
	}
	if err := fork(1); !errors.Is(err, ErrFork) {
		t.Fatalf("a conflict after the torn tail must still refuse: %v", err)
	}
	recs, err := s.Rejections(queueID, producer())
	if err != nil || len(recs) != 2 {
		t.Fatalf("the new proof must be written after the cut tail: %d %v", len(recs), err)
	}
}

// QG21: a record outlives nothing: once every entry in it is past retention, Sweep
// removes it.
func TestForkRecordIsSweptAfterRetention(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	fork := es[0]
	fork.PayloadHash[0] ^= 1
	fork.CiphertextHash = sha256Of([]byte("x"))
	if err := s.Append(fork, sigs[0], []byte("x")); !errors.Is(err, ErrFork) {
		t.Fatal(err)
	}
	c.t = c.t.Add(DefaultRetention + time.Hour)
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if recs, _ := s.Rejections(queueID, producer()); len(recs) != 0 {
		t.Fatalf("an expired record must be swept, %d remain", len(recs))
	}
}
