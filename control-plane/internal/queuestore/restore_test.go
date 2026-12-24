package queuestore

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// QG89: a replica that lost its tip file is not caught up; after RestoreCaughtUp it is, and the
// marker survives a reopen. A store that was never lost refuses the restore.
func TestRestoreCaughtUpAfterALostTipFile(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		st, err := Open(Config{Enabled: true, Dir: dir, Now: time.Now, BlockHeight: func() uint64 { return 100 }})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	queue := []byte("lost-q")
	var prod [32]byte
	prod[0] = 9
	var prev [32]byte
	st := open()
	for seq := uint64(1); seq <= 2; seq++ {
		ct := []byte{byte(seq)}
		e := queueentry.Entry{QueueID: queue, ProducerKey: prod, Sequence: seq, PrevEntryHash: prev,
			PayloadHash: sha256.Sum256(ct), CiphertextHash: sha256.Sum256(ct), Deadline: 500}
		if err := st.Append(e, []byte("sig"), ct); err != nil {
			t.Fatal(err)
		}
		prev, _ = queueentry.EntryHash(e)
	}
	st.Close()
	if err := os.Remove(filepath.Join(dir, tipsName)); err != nil {
		t.Fatal(err)
	}
	st = open()
	if st.CaughtUp() {
		t.Fatal("a replica that lost its tip file is caught up")
	}
	if err := st.RestoreCaughtUp(); err != nil {
		t.Fatalf("RestoreCaughtUp: %v", err)
	}
	if !st.CaughtUp() {
		t.Fatal("restore did not mark the replica caught up")
	}
	st.Close()
	st = open()
	defer st.Close()
	if !st.CaughtUp() {
		t.Fatal("the restored marker did not survive a reopen")
	}
	if got := st.Tip(queue, prod); got != 2 {
		t.Fatalf("tip after reopen %d, want 2", got)
	}
}

func TestRestoreRefusesAStoreThatWasNeverLost(t *testing.T) {
	st, err := Open(Config{Enabled: true, Dir: t.TempDir(), Now: time.Now, BlockHeight: func() uint64 { return 100 }})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.RestoreCaughtUp(); err != ErrNotLost {
		t.Fatalf("restore on a store that was not lost: %v", err)
	}
}
