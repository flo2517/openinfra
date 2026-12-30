package queuestore

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// stateIDName is the state directory's identity file, written once beside the tips at InitCaughtUp. The
// marker repeats its value, so a marker found beside another state folder is refused rather than removed
// (QG102): a wrong folder that holds no tips must not take the vote away.
const stateIDName = "state.id"

// ErrWrongStateDir reports that the marker belongs to another state directory than the one given.
var ErrWrongStateDir = errors.New("queuestore: the state directory does not belong to this store (its identity differs from the caught-up marker); refusing to open, the marker is kept")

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
	id, err := newStateID()
	if err != nil {
		return err
	}
	if err := writeDurable(filepath.Join(s.stateDir(), stateIDName), []byte(id+"\n")); err != nil {
		return err
	}
	if err := syncDir(s.stateDir()); err != nil {
		return err
	}
	if err := mkdirDurable(s.cfg.Dir); err != nil {
		return err
	}
	return s.writeMarker(id)
}

// newStateID returns a random identity for one state directory.
func newStateID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// writeDurable writes a small file durably: temporary file, sync, rename.
func writeDurable(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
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
	return fsys.Rename(tmp, path)
}

// checkBinding refuses to open a store whose marker names another state directory (QG102). A marker
// without an identity line (written before this check) is accepted as before. It never removes the marker.
func (s *Store) checkBinding() error {
	raw, err := fsys.ReadFile(s.caughtUpPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	want := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "state="); ok {
			want = v
		}
	}
	if want == "" {
		return nil
	}
	have, err := fsys.ReadFile(filepath.Join(s.stateDir(), stateIDName))
	if err != nil || !bytes.Equal(bytes.TrimSpace(have), []byte(want)) {
		return ErrWrongStateDir
	}
	return nil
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

// writeMarker writes the caught-up marker durably (temporary file, sync, rename, directory sync). It names
// the state directory's identity (QG102).
func (s *Store) writeMarker(stateID string) error {
	tmp := s.caughtUpPath() + ".tmp"
	m, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := m.WriteAt([]byte("caught-up\nstate="+stateID+"\n"), 0); err != nil {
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
