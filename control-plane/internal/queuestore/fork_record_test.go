package queuestore

import (
	"bytes"
	"crypto/sha256"
	"errors"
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
	if !bytes.Equal(recs[0].Ciphertext, forkCT) || !bytes.Equal(recs[0].Signature, sigs[0]) {
		t.Fatal("the rejection must keep the conflicting entry's ciphertext and signature")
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
