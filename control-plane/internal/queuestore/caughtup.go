package queuestore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// caughtUpName is the durable marker that a replica holds every entry it should.
// Only the store writes it: at the first open of a directory made for a new
// replica, while the directory is still empty (QG30). A directory without the
// marker is not caught up, so a replica that lost its disk cannot vote until its
// repair path (not yet built) writes it through the store.
const caughtUpName = "caught-up"

func (s *Store) caughtUpPath() string { return filepath.Join(s.cfg.Dir, caughtUpName) }

// initCaughtUp writes the marker for a new replica's empty directory, durably.
func (s *Store) initCaughtUp() error {
	if !s.cfg.NewReplica {
		return nil
	}
	if _, err := fsys.Stat(s.caughtUpPath()); err == nil {
		return nil
	}
	if !s.emptyForNewReplica() {
		return nil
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
	if len(s.chains) > 0 {
		return false
	}
	entries, err := fsys.ReadDir(filepath.Join(s.cfg.Dir, "queue"))
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	return err == nil && len(entries) == 0
}

// CaughtUp reports whether the store's own marker says this replica is caught up.
func (s *Store) CaughtUp() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := fsys.Stat(s.caughtUpPath())
	return err == nil
}
