package queuestore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// One test per condition of the caught-up rule (tips.go).

// Rule 3, a torn tail: three bytes cut short after the last good record. Open cuts
// them, the replica stays caught up, and the next tip is readable after a restart.
func TestRuleTornTipTailIsCutAndStaysCaughtUp(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	f, err := os.OpenFile(filepath.Join(state, tipsName), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte{0, 9, 9})
	f.Close()
	s := reopen(t, dir, state, c)
	if !s.CaughtUp() {
		t.Fatal("a torn tip tail was never confirmed: the replica stays caught up")
	}
	es, cts, sigs := seq(t, 1, 4, [32]byte{})
	appendAll(t, s, es[3:], cts[3:], sigs[3:])
	s.Close()
	s = reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("a tip written after the cut must read back")
	}
	recs, _, _, _ := parseTips(mustRead(t, filepath.Join(state, tipsName)))
	if len(recs) != 1 || recs[mustKey(t)].seq != 4 {
		t.Fatalf("the tip after the cut must be sequence 4, got %+v", recs)
	}
}

// Rule 3, damage before the tail: a byte flipped in the first of three records. The
// damage is followed by intact records, so it is not a torn tail: the replica is not
// caught up.
func TestRuleDamageBeforeTheTailIsLost(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	path := filepath.Join(state, tipsName)
	raw := mustRead(t, path)
	raw[10] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("damage before the tail must not be cut and must lose caught-up")
	}
}

// Rule 4 and QG34: the tip file is missing while chains and the marker remain.
func TestRuleMissingTipFileIsLost(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	if err := os.Remove(filepath.Join(state, tipsName)); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a missing tip file with chains is not caught up")
	}
}

// Rule 4: a chain with entries and no tip record. The file exists but is empty.
func TestRuleChainWithoutTipRecordIsLost(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	if err := os.WriteFile(filepath.Join(state, tipsName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a chain with entries and no tip record is not caught up")
	}
}

// Rule 5: the marker is removed by hand, or lost; the state alone is not enough.
func TestRuleMissingMarkerIsNotCaughtUp(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	if err := os.Remove(filepath.Join(dir, caughtUpName)); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("without the marker a replica is not caught up")
	}
}

// Going back in time, tip only: the tip file comes from an earlier copy while the
// store holds newer entries. The store is authoritative for content, so the replica
// stays caught up, and a fork at a sequence it already holds is still refused.
func TestRuleRolledBackTipFileIsSafe(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es[:1], cts[:1], sigs[:1])
	old := mustRead(t, filepath.Join(state, tipsName))
	appendAll(t, s, es[1:], cts[1:], sigs[1:])
	s.Close()
	if err := os.WriteFile(filepath.Join(state, tipsName), old, 0o600); err != nil {
		t.Fatal(err)
	}
	s = reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("a rolled-back tip file with the store ahead is still caught up")
	}
	fork := es[2]
	fork.PayloadHash[0] ^= 1
	ct := []byte("another")
	fork.CiphertextHash = sha256Of(ct)
	if err := s.Append(fork, sigs[2], ct); !errors.Is(err, ErrFork) {
		t.Fatalf("a fork at a held sequence must still be refused: %v", err)
	}
}

// QG36: repeated records are compacted at open, to one record per chain.
func TestRuleRepeatedTipRecordsAreCompacted(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t) // three appends: three records
	s := reopen(t, dir, state, c)
	s.Close()
	raw := mustRead(t, filepath.Join(state, tipsName))
	if want := tipLen(len(queueID)); len(raw) != want {
		t.Fatalf("the tip file must hold one record per chain: %d bytes, want %d", len(raw), want)
	}
	s = reopen(t, dir, state, c)
	defer s.Close()
	if !s.CaughtUp() {
		t.Fatal("compaction keeps the replica caught up")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustKey(t *testing.T) string {
	t.Helper()
	_, key := chainKey(queueID, producer())
	return key
}
