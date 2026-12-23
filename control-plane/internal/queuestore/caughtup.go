package queuestore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// caughtUpName is the durable marker that a replica holds every entry it should.
// It is written only by InitCaughtUp, the one-time init of a new replica, and it is
// removed at open when the tips show that the directory is not what was confirmed
// (QG31). Nothing else sets it.
const caughtUpName = "caught-up"

// ErrNotNew is returned by InitCaughtUp when the directory is not a new replica: it
// holds entries, a tip record, or the marker already.
var ErrNotNew = errors.New("queuestore: not a new replica: the directory already holds entries, a tip record or the caught-up marker")

func (s *Store) caughtUpPath() string { return filepath.Join(s.cfg.Dir, caughtUpName) }

// InitCaughtUp is the one-time init of a new replica (QG31). It writes the caught-up
// marker durably, and only into a directory that holds nothing: no chain, no tip
// record and no marker. A replica that lost its disk is not new and is refused.
func (s *Store) InitCaughtUp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.chains) > 0 || len(s.tips) > 0 || !s.emptyForNewReplica() {
		return ErrNotNew
	}
	if _, err := fsys.Stat(s.caughtUpPath()); err == nil {
		return ErrNotNew
	}
	if _, err := fsys.Stat(s.tipsPath()); err == nil {
		return ErrNotNew
	}
	if err := mkdirDurable(s.cfg.Dir); err != nil {
		return err
	}
	tmp := s.caughtUpPath() + ".tmp"
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt([]byte("caught-up\n"), 0); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.caughtUpPath()); err != nil {
		return err
	}
	return syncDir(s.cfg.Dir)
}

// emptyForNewReplica reports whether the directory holds no chains and no records.
func (s *Store) emptyForNewReplica() bool {
	entries, err := fsys.ReadDir(filepath.Join(s.cfg.Dir, "queue"))
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	return err == nil && len(entries) == 0
}

// CaughtUp reports whether the store's marker is present and the tips agree with
// the directory. It is the only answer the node signs with (QG30, QG31).
func (s *Store) CaughtUp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lost {
		return false
	}
	_, err := fsys.Stat(s.caughtUpPath())
	return err == nil
}
