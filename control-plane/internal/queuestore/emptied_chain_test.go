package queuestore

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// a removed producer's chain, swept to nothing, keeps its tip record and no file. A restart must
// keep the replica caught up, and the chain must go on at its tip: sequence 11 is stored, 1 is refused.
func TestEmptiedUnlistedChainSurvivesRestart(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	con := [32]byte{21}
	cf := cfg(dir, c)
	cf.StateDir = state
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.BlockHeight = func() uint64 { return 100 }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) {
		return [][32]byte{con}, [][32]byte{{7}} // the producer is no longer listed
	}
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	for i := 0; i < 5; i++ {
		if _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	s, err = Open(cf)
	if err != nil {
		t.Fatalf("reopen after the last segment was freed: %v", err)
	}
	if !s.CaughtUp() {
		t.Fatal("the replica lost its vote after freeing an unlisted chain")
	}
	next, nct, nsig := seq(t, 11, 1, es[9].PrevEntryHash)
	h, _ := queueentry.EntryHash(es[9])
	next[0].PrevEntryHash = h
	if err := s.Append(next[0], nsig[0], nct[0]); err != nil {
		t.Fatalf("sequence 11 refused after the restart: %v", err)
	}
	if _, err := s.Get(queueID, producer(), 1); err == nil {
		t.Fatal("sequence 1 must stay expired, not come back")
	}
	s.Close()

	s, err = Open(cf)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("not caught up after the second restart")
	}
}

// when the policy cannot be read, nothing counts as removed. An empty producer list is listed,
// so a listed producer's last segment stays.
func TestEmptyProducerListFreesNothingTheLastSegment(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	con := [32]byte{21}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.BlockHeight = func() uint64 { return 100 }
	cf.Policy = func([]byte) ([][32]byte, [][32]byte) { return [][32]byte{con}, nil }
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	for i := 0; i < 5; i++ {
		if _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if s.queues[hex.EncodeToString(queueID)] == 0 {
		t.Fatal("an empty producer list freed a listed producer's last segment")
	}
	s.Close()
}

// a removed producer is listed again, its first entry (11) creates a segment file, and the node stops
// before that record is whole. The file is empty, or cut in half. The replica must stay caught up at tip 10.
func TestEmptiedChainWithAnEmptyOrTornNextFileKeepsItsVote(t *testing.T) {
	for _, keep := range []string{"empty", "half"} {
		dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
		con := [32]byte{21}
		cf := cfg(dir, c)
		cf.StateDir = state
		cf.MaxSegmentBytes = 200
		cf.Retention = 24 * time.Hour
		cf.BlockHeight = func() uint64 { return 100 }
		cf.Policy = func([]byte) ([][32]byte, [][32]byte) { return [][32]byte{con}, [][32]byte{{7}} }
		s, err := Open(cf)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.InitCaughtUp(); err != nil {
			t.Fatal(err)
		}
		es, cts, sigs := seq(t, 1, 10, [32]byte{})
		appendAll(t, s, es, cts, sigs)
		ackAll(t, s, con)
		c.t = c.t.Add(48 * time.Hour)
		for i := 0; i < 5; i++ {
			if _, err := s.Sweep(); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
		tipsBefore := mustRead(t, filepath.Join(state, tipsName))

		// Entry 11 is written, then the crash: the tip record is put back and the file is cut.
		s, err = Open(cf)
		if err != nil {
			t.Fatal(err)
		}
		next, nct, nsig := seq(t, 11, 1, es[9].PrevEntryHash)
		h, _ := queueentry.EntryHash(es[9])
		next[0].PrevEntryHash = h
		if err := s.Append(next[0], nsig[0], nct[0]); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if err := os.WriteFile(filepath.Join(state, tipsName), tipsBefore, 0o600); err != nil {
			t.Fatal(err)
		}
		qh := hex.EncodeToString(queueID)
		pk := producer()
		seg := filepath.Join(dir, "queue", qh, hex.EncodeToString(pk[:]), "00000001.log")
		raw, err := os.ReadFile(seg)
		if err != nil {
			t.Fatal(err)
		}
		cut := raw[:0]
		if keep == "half" {
			cut = raw[:len(raw)/2]
		}
		if err := os.WriteFile(seg, cut, 0o600); err != nil {
			t.Fatal(err)
		}

		s, err = Open(cf)
		if err != nil {
			t.Fatalf("%s: reopen: %v", keep, err)
		}
		if !s.CaughtUp() {
			t.Fatalf("%s: the replica lost its vote", keep)
		}
		next, nct, nsig = seq(t, 11, 1, es[9].PrevEntryHash)
		next[0].PrevEntryHash = h
		if err := s.Append(next[0], nsig[0], nct[0]); err != nil {
			t.Fatalf("%s: sequence 11 refused: %v", keep, err)
		}
		if _, err := s.Get(queueID, pk, 1); !errors.Is(err, ErrExpired) {
			t.Fatalf("%s: sequence 1 must be expired, got %v", keep, err)
		}
		s.Close()
	}
}
