package queuestore

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newReplicaStore opens a store whose tips live in a separate state directory, as
// the node's key does, and runs the one-time init.
func newReplicaStore(t *testing.T, dir, state string, c *clock) *Store {
	t.Helper()
	cf := cfg(dir, c)
	cf.StateDir = state
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reopen(t *testing.T, dir, state string, c *clock) *Store {
	t.Helper()
	cf := cfg(dir, c)
	cf.StateDir = state
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The one-time init writes the marker into an empty directory, and only once.
func TestInitCaughtUpIsOneTime(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if s.CaughtUp() {
		t.Fatal("before init a replica is not caught up")
	}
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	if !s.CaughtUp() {
		t.Fatal("init must mark the replica caught up")
	}
	s.Close()
	s = reopen(t, dir, state, c)
	if !s.CaughtUp() {
		t.Fatal("a restart must keep the marker")
	}
	if err := s.InitCaughtUp(); !errors.Is(err, ErrNotNew) {
		t.Fatalf("a second init must be refused: %v", err)
	}
	s.Close()
}

// After init, three entries and their tips: the common state the three cases below
// damage. It returns the directories and the closed store's clock.
func storeWithThreeEntries(t *testing.T) (dir, state string, c *clock) {
	t.Helper()
	dir, state, c = t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	if !s.CaughtUp() {
		t.Fatal("a replica that stored its entries is caught up")
	}
	s.Close()
	return dir, state, c
}

// QG31 case 1: the queue directory is removed and the marker is left. The tips
// still record three entries, so the replica is not caught up.
func TestQueueDirRemovedWithMarkerLeftIsNotCaughtUp(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	if err := os.RemoveAll(filepath.Join(dir, "queue")); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("the tips record entries this directory lost: not caught up")
	}
}

// QG31 case 2: the whole store directory is lost. A fresh directory is not new
// (the tips exist), so init is refused and the replica is not caught up.
func TestWholeStoreDirLostIsNotCaughtUp(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil { // a fresh, empty disk
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a lost directory with tips is not caught up")
	}
	if err := s.InitCaughtUp(); !errors.Is(err, ErrNotNew) {
		t.Fatalf("a replica with tips is not new, init must refuse: %v", err)
	}
}

// QG31 case 3: the last record is damaged, and open cuts the torn tail. The chain
// is now shorter than its recorded tip, so the replica is not caught up.
func TestDamagedLastRecordCutAtOpenIsNotCaughtUp(t *testing.T) {
	dir, state, c := storeWithThreeEntries(t)
	segs, err := filepath.Glob(filepath.Join(dir, "queue", "*", "*", "*.log"))
	if err != nil || len(segs) == 0 {
		t.Fatalf("no segment: %v", err)
	}
	fi, err := os.Stat(segs[len(segs)-1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(segs[len(segs)-1], fi.Size()-7); err != nil {
		t.Fatal(err)
	}
	s := reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a tail cut at open leaves the chain below its tip: not caught up")
	}
}

// QG31 case 4: an old backup of the store directory, with its marker, is restored
// over the current one. Its chain is shorter than the tips, so it is not caught up.
func TestRestoredOldBackupIsNotCaughtUp(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es[:2], cts[:2], sigs[:2])
	s.Close()
	backup := filepath.Join(t.TempDir(), "backup")
	copyTree(t, dir, backup)
	s = reopen(t, dir, state, c)
	appendAll(t, s, es[2:], cts[2:], sigs[2:])
	s.Close()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	copyTree(t, backup, dir)
	s = reopen(t, dir, state, c)
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a restored older copy is below the tips: not caught up")
	}
}

// copyTree copies every regular file under src into dst.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// QG102: a wrong state folder that exists and holds no tips must not take the marker away. The store
// refuses to open beside it, the marker stays, and the right folder still opens as caught up.
func TestWrongExistingStateDirIsRefusedAndKeepsTheMarker(t *testing.T) {
	dir, state, c := t.TempDir(), t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s := newReplicaStore(t, dir, state, c)
	if err := s.InitCaughtUp(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	other := t.TempDir()
	cf := cfg(dir, c)
	cf.StateDir = other
	if _, err := Open(cf); !errors.Is(err, ErrWrongStateDir) {
		t.Fatalf("opening beside another state folder: %v, want ErrWrongStateDir", err)
	}
	if _, err := os.Stat(filepath.Join(dir, caughtUpName)); err != nil {
		t.Fatalf("the marker was removed by the refused open: %v", err)
	}
	s = reopen(t, dir, state, c)
	if !s.CaughtUp() {
		t.Fatal("the right state folder must still open as caught up")
	}
	s.Close()
}
