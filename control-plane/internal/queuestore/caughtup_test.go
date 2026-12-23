package queuestore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// QG30: a new replica's directory is caught up from the store's own marker; a
// reopen keeps it; a directory with chains and no marker is not caught up.
func TestCaughtUpComesFromTheStore(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.NewReplica = true
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	if !s.CaughtUp() {
		t.Fatal("a new replica's empty directory must be caught up")
	}
	s.Close()
	s, _ = Open(cfg(dir, c)) // reopened without NewReplica: the marker stays
	if !s.CaughtUp() {
		t.Fatal("a restart must keep the caught-up marker")
	}
	s.Close()
}

// A directory that is not new (chains present) and has no marker is not caught up,
// even when NewReplica is set: it may be a replica that lost its marker.
func TestDirectoryWithChainsIsNotCaughtUp(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()
	if err := os.Remove(filepath.Join(dir, caughtUpName)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	cf := cfg(dir, c)
	cf.NewReplica = true
	s, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a directory with chains and no marker must not be caught up")
	}
}

// Without NewReplica an empty directory is not caught up: a replica that lost its
// disk starts that way until its repair writes the marker.
func TestEmptyDirectoryWithoutNewReplicaIsNotCaughtUp(t *testing.T) {
	s, _ := Open(cfg(t.TempDir(), &clock{time.Unix(1_000_000, 0)}))
	defer s.Close()
	if s.CaughtUp() {
		t.Fatal("a replica that did not start new must not be caught up")
	}
}
