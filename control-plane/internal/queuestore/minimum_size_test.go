package queuestore

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// bigEntries builds n chained records whose ciphertext is size bytes, so a small queue fills in a few entries.
func bigEntries(t *testing.T, from, n int, prev [32]byte, size int) ([]queueentry.Entry, [][]byte, [][]byte) {
	t.Helper()
	var es []queueentry.Entry
	var cts, sigs [][]byte
	for i := 0; i < n; i++ {
		ct := make([]byte, size)
		ct[0] = byte(from + i)
		e := queueentry.Entry{QueueID: queueID, ProducerKey: producer(), Sequence: uint64(from + i), PrevEntryHash: prev,
			Group: []byte("g"), PayloadHash: [32]byte{byte(from + i)}, CiphertextHash: sha256.Sum256(ct), Deadline: 500}
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
		cts = append(cts, ct)
		sigs = append(sigs, []byte{'s', byte(from + i)})
		prev = h
	}
	return es, cts, sigs
}

// A queue at its minimum size (three entries of the largest stored size, one producer) fills, and once every
// entry is acknowledged it still refuses new entries until retention has passed (ADR-060 Space rule and Amendment
// 8). After retention it takes them again.
func TestFullMinimumQueueTakesEntriesAgainOnlyAfterRetention(t *testing.T) {
	dir, state := t.TempDir(), t.TempDir()
	c := &clock{time.Unix(1_000_000, 0)}
	block := uint64(100)
	cf := cfg(dir, c)
	cf.StateDir = state
	cf.Retention = 24 * time.Hour
	cf.BlockHeight = func() uint64 { return block }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) { return [][32]byte{consumer}, [][32]byte{producer()} }
	const stored = 272 << 10
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	s.SetQueueProducers(queueID, 1)
	s.SetQueueLimit(queueID, 3*stored)

	var prev [32]byte
	next := 1
	for {
		es, cts, sigs := bigEntries(t, next, 1, prev, MaxEntryBytes-100)
		err := s.Append(es[0], sigs[0], cts[0])
		if errors.Is(err, ErrResourceExhausted) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		prev, _ = queueentry.EntryHash(es[0])
		next++
		if next > 10 {
			t.Fatal("the queue never filled at its minimum size")
		}
	}
	filled := next - 1
	if filled < 1 {
		t.Fatal("nothing was stored before the queue filled")
	}
	for seq := uint64(1); seq <= uint64(filled); seq++ {
		st, err := s.Receive(queueID, producer(), consumer, 10, 3)
		if err != nil {
			t.Fatalf("receive %d: %v", seq, err)
		}
		if err := ackAt(t, s, queueID, producer(), consumer, st.Entry.Sequence); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := bigEntries(t, next, 1, prev, MaxEntryBytes-100)
	if err := s.Append(es[0], sigs[0], cts[0]); !errors.Is(err, ErrResourceExhausted) {
		t.Fatalf("a full, fully acked queue must refuse before retention has passed, got %v", err)
	}
	c.t = c.t.Add(48 * time.Hour)
	for i := 0; i < 3; i++ {
		if _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Append(es[0], sigs[0], cts[0]); err != nil {
		t.Fatalf("after retention the queue must take a new entry: %v", err)
	}
}
