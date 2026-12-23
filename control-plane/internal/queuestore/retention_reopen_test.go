package queuestore

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// QG41: after retention frees old segments, a restart must keep the chain readable,
// appendable and complete at its tip. The store must not refuse or lose a message.
func TestRetentionSurvivesReopen(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(cf)
	if err != nil {
		t.Fatalf("reopen after retention: %v", err)
	}
	defer s.Close()
	if _, err := s.Get(queueID, producer(), 10); err != nil {
		t.Fatalf("newest record lost on reopen: %v", err)
	}
	if _, err := s.Get(queueID, producer(), 1); !errors.Is(err, ErrExpired) {
		t.Fatalf("seq 1 should still be expired after reopen: %v", err)
	}
	next, nct, nsig := seq(t, 11, 1, es[9].PrevEntryHash)
	h, _ := queueentry.EntryHash(es[9])
	next[0].PrevEntryHash = h
	if err := s.Append(next[0], nsig[0], nct[0]); err != nil {
		t.Fatalf("append after reopen refused: %v", err)
	}
}

// QG41: bytes freed by retention must count against the quota again, both before and
// after a restart. A quota that stays full after a sweep refuses messages it has room for.
func TestRetentionFreedBytesCountAfterReopen(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	appendAll(t, s, es, cts, sigs)
	qh := hex.EncodeToString(queueID)
	full := s.queues[qh]
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if after := s.queues[qh]; after >= full {
		t.Fatalf("sweep freed nothing: before %d after %d", full, after)
	}
	s.Close()
	s, err = Open(cf)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	var held int64
	for _, c := range s.chains {
		if c.queueHex == qh {
			held += c.bytes
		}
	}
	if got := s.queues[qh]; got != held {
		t.Fatalf("queue bytes after reopen %d, chains hold %d", got, held)
	}
	h, _ := queueentry.EntryHash(es[9])
	next, nct, nsig := seq(t, 11, 4, h)
	for i := range next {
		if i > 0 {
			hh, _ := queueentry.EntryHash(next[i-1])
			next[i].PrevEntryHash = hh
		}
		if err := s.Append(next[i], nsig[i], nct[i]); err != nil {
			t.Fatalf("append %d after reopen refused: %v", i, err)
		}
	}
}

// QG41: segment names must never be reused. Retention removes the oldest files, and
// the next rotation used to take len(segments)+1 as its name, which is the name of a
// file still on disk: the append was refused. Each rotation now takes a new name.
func TestRetentionNeverReusesASegmentName(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	removed, err := s.Sweep()
	if err != nil || removed < 2 {
		t.Fatalf("need at least two segments freed, got %d, %v", removed, err)
	}
	h, _ := queueentry.EntryHash(es[9])
	next, nct, nsig := seq(t, 11, 12, h)
	for i := range next {
		if i > 0 {
			hh, _ := queueentry.EntryHash(next[i-1])
			next[i].PrevEntryHash = hh
		}
		if err := s.Append(next[i], nsig[i], nct[i]); err != nil {
			t.Fatalf("append %d after sweep refused (segment name reused): %v", i, err)
		}
	}
	s.Close()
	s, err = Open(cf)
	if err != nil {
		t.Fatalf("reopen after rotation: %v", err)
	}
	defer s.Close()
	if _, err := s.Get(queueID, producer(), 22); err != nil {
		t.Fatalf("newest record lost: %v", err)
	}
}
