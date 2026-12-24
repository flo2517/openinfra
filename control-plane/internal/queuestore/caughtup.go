package queuestore

import (
	"encoding/hex"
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

// InitCaughtUp is the one-time init of a new replica's state (QG35). It creates the
// empty tip file and then the marker, durably, and only into a state that holds
// nothing: no chain, no tip record and no marker. It is called by queuenode.InitReplica,
// which creates the node key in the same step and refuses an existing key.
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
	if err := mkdirDurable(s.stateDir()); err != nil {
		return err
	}
	f, err := fsys.OpenFile(s.tipsPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := syncDir(s.stateDir()); err != nil {
		return err
	}
	if err := mkdirDurable(s.cfg.Dir); err != nil {
		return err
	}
	return s.writeMarker()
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

// CheckNew reports whether the state is one a new replica may be initialised into,
// without writing anything (the same conditions as InitCaughtUp).
func (s *Store) CheckNew() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.chains) > 0 || len(s.tips) > 0 || !s.emptyForNewReplica() {
		return ErrNotNew
	}
	for _, p := range []string{s.caughtUpPath(), s.tipsPath()} {
		if _, err := fsys.Stat(p); err == nil {
			return ErrNotNew
		}
	}
	return nil
}

// writeMarker writes the caught-up marker durably (temporary file, sync, rename, directory sync).
func (s *Store) writeMarker() error {
	tmp := s.caughtUpPath() + ".tmp"
	m, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := m.WriteAt([]byte("caught-up\n"), 0); err != nil {
		m.Close()
		return err
	}
	if err := m.Sync(); err != nil {
		m.Close()
		return err
	}
	if err := m.Close(); err != nil {
		return err
	}
	if err := fsys.Rename(tmp, s.caughtUpPath()); err != nil {
		return err
	}
	return syncDir(s.cfg.Dir)
}

// ErrNotLost is returned by RestoreCaughtUp for a store that was not marked lost.
var ErrNotLost = errors.New("queuestore: the store is not marked lost, so there is nothing to restore")

// RestoreCaughtUp writes the caught-up marker again for a replica that lost its disk (QG89). The
// node calls it only after it has repaired every chain to its quorum end. It refuses a store that
// was not lost, so it cannot turn a new or never-caught-up replica into a voting one. A missing tip
// file is created, and the store is no longer lost after the marker is written.
func (s *Store) RestoreCaughtUp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("queuestore: closed")
	}
	if !s.lost {
		return ErrNotLost
	}
	if err := mkdirDurable(s.stateDir()); err != nil {
		return err
	}
	f, err := fsys.OpenFile(s.tipsPath(), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := syncDir(s.stateDir()); err != nil {
		return err
	}
	// The tip file was lost with the disk: write a tip for every chain the directory holds, so a
	// reopen sees the directory as the confirmed one.
	for _, c := range s.chains {
		if c.tipSeq == 0 {
			continue
		}
		queueID, err := hexDecode(c.queueHex)
		if err != nil {
			return err
		}
		var producer [32]byte
		pk, err := hexDecode(c.producerHex)
		if err != nil || len(pk) != 32 {
			return errors.New("queuestore: a chain's producer is not 32 bytes")
		}
		copy(producer[:], pk)
		if err := s.writeChainTip(queueID, producer, c.tipSeq, c.tipHash, c.firstSeq); err != nil {
			return err
		}
	}
	if err := s.writeMarker(); err != nil {
		return err
	}
	s.lost = false
	return nil
}

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
