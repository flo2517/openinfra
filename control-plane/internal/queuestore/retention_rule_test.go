package queuestore

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// tipsSize is the length of the tip file on disk.
func tipsSize(t *testing.T, state string) int64 {
	t.Helper()
	fi, err := os.Stat(filepath.Join(state, tipsName))
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// appendOneMore stores entry 4 on a reopened replica, then leaves its tip record
// torn: the store is one entry ahead, which is the only torn tip that may stay caught up.
func storeAheadByOne(t *testing.T) (dir, state string, c *clock) {
	t.Helper()
	dir, state, c = storeWithThreeEntries(t)
	s := reopen(t, dir, state, c)
	es, cts, sigs := seq(t, 1, 4, [32]byte{})
	appendAll(t, s, es[3:], cts[3:], sigs[3:])
	s.Close()
	size := tipsSize(t, state)
	if err := os.Truncate(filepath.Join(state, tipsName), size-int64(tipLen(len(queueID)))+3); err != nil {
		t.Fatal(err)
	}
	return dir, state, c
}

// QG38: a torn tip is caught up only when the store is ahead of exactly that chain.
func TestRuleTornTipWhenStoreIsAheadByOneStaysCaughtUp(t *testing.T) {
	dir, state, c := storeAheadByOne(t)
	s := reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("a torn tip one entry behind the store is cut, and the replica stays caught up")
	}
	recs, _, _, _ := parseTips(mustRead(t, filepath.Join(state, tipsName)))
	if recs[mustKey(t)].seq != 4 {
		t.Fatalf("the tip must be raised to the store's sequence 4, got %d", recs[mustKey(t)].seq)
	}
}

// QG38 (a): a damaged length in the middle of the tips is damage. The good records after
// it are never cut: the tip file is left exactly as it was, and the replica is lost.
func TestRuleDamagedLengthInTheMiddleIsLost(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	path := filepath.Join(state, tipsName)
	raw := mustRead(t, path)
	n := int(binary.BigEndian.Uint16(raw))
	binary.BigEndian.PutUint16(raw[tipLen(n):], uint16(n)) // second record gets a wrong length
	raw[tipLen(n)+1] ^= 0x40
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, path)
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a damaged length before good records must be lost, not cut")
	}
	if after := mustRead(t, path); !bytes.Equal(before, after) {
		t.Fatalf("the good records after the damage were cut: %d bytes before, %d after", len(before), len(after))
	}
}

// QG39: a chain's first record is durable before its first segment exists. A kill in
// between leaves only that record, and the replica stays caught up.
func TestRuleFirstRecordBeforeFirstSegmentStaysCaughtUp(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	if err := s.ensureTip(queueID, producer(), 0, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("a sequence-0 record with no segment yet must not cost the vote")
	}
}

// QG40: a segment file missing below the recorded first sequence is lost. The file
// that Sweep removed is recorded before its removal, so the same gap seen after an
// expiry is still caught up.
func TestRuleMissingFirstSegmentIsLost(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	con := [32]byte{21}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	cf.StateDir = state
	s := reopenWith(t, cf)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es[:5], cts[:5], sigs[:5])
	c.t = c.t.Add(48 * time.Hour) // the first entries expire
	appendAll(t, s, es[5:], cts[5:], sigs[5:])
	ackAll(t, s, con)
	if removed, err := s.Sweep(); err != nil || removed == 0 {
		t.Fatalf("sweep must free an expired segment: %d %v", removed, err)
	}
	s.Close()
	s = reopenWith(t, cf)
	if !s.CaughtUp() {
		t.Fatal("setup: a replica that stored and swept its entries is caught up")
	}
	s.Close()
	files, _ := filepath.Glob(filepath.Join(dir, "queue", "*", "*", "*.log"))
	if len(files) < 2 {
		t.Fatalf("need two retained segments, have %d", len(files))
	}
	sort.Strings(files)
	if err := os.Remove(files[0]); err != nil { // the oldest retained file goes missing
		t.Fatal(err)
	}
	s = reopenWith(t, cf)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a segment missing below the recorded first sequence is lost")
	}
}

// QG42: a tip that went back behind the store is raised at open, so a later loss of
// the store's tail is seen at the next open.
func TestRuleRolledBackTipIsRaisedAtOpen(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	path := filepath.Join(state, tipsName)
	raw := mustRead(t, path)
	cut := tipLen(len(queueID)) // keep the first two records only
	if err := os.WriteFile(path, raw[:2*cut], 0o600); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("a rolled-back tip with the store ahead is safe")
	}
	recs, _, _, _ := parseTips(mustRead(t, path))
	if recs[mustKey(t)].seq != 3 {
		t.Fatalf("the tip must be raised to the store's sequence 3, got %d", recs[mustKey(t)].seq)
	}
}

// reopenWith opens the store with the test's own configuration (consumers and block height
// for the lease records), on the same state directory.
func reopenWith(t *testing.T, cf Config) *Store {
	t.Helper()
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
