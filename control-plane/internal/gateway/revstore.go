package gateway

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrIngressRevision is returned when a revision is not newer than the one recorded
// for the same lease and gateway, and it is not the same declaration.
var ErrIngressRevision = errors.New("ingress revision is not newer than the last recorded, and is not the same declaration")

// ErrStoreBusy is returned when a pair wrote too recently (GR6, write limit).
var ErrStoreBusy = errors.New("revision store: this lease and gateway wrote too recently")

// ErrStoreLocked is returned when another process holds the store (GR6d).
var ErrStoreLocked = errors.New("revision store is held by another process")

// DefaultMinWriteInterval limits how often one (lease, gateway) pair may write
// (proposed: 10 s). It bounds disk writes from a flood of declarations.
const DefaultMinWriteInterval = 10 * time.Second

// compactAfter is the number of log lines beyond the live entries at which the
// log is rewritten as a snapshot.
const compactAfter = 1024

type pairKey struct {
	lease   uint64
	gateway [32]byte
}

type recorded struct {
	revision uint64
	digest   [32]byte
}

// RevisionStore keeps, per (lease, gateway) pair, the last recorded revision and
// its digest (GR6, GR6b). It is an append-only log that is compacted now and then.
// An exclusive lock on a sidecar file keeps a second process from sharing it.
type RevisionStore struct {
	mu          sync.Mutex
	path        string
	lock        *os.File
	log         *os.File
	live        map[pairKey]recorded
	lastWrite   map[pairKey]time.Time
	lines       int
	minInterval time.Duration
	now         func() time.Time
}

// OpenRevisionStore opens or creates the store at path. It takes the lock first,
// so a second process fails here rather than corrupting the log.
func OpenRevisionStore(path string, now func() time.Time) (*RevisionStore, error) {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, ErrStoreLocked
	}
	s := &RevisionStore{
		path: path, lock: lock, live: map[pairKey]recorded{},
		lastWrite: map[pairKey]time.Time{}, minInterval: DefaultMinWriteInterval, now: now,
	}
	if err := s.load(); err != nil {
		s.Close()
		return nil, err
	}
	log, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.log = log
	return s, nil
}

// Close releases the log and the lock.
func (s *RevisionStore) Close() error {
	if s.log != nil {
		s.log.Close()
	}
	if s.lock != nil {
		syscall.Flock(int(s.lock.Fd()), syscall.LOCK_UN)
		s.lock.Close()
	}
	return nil
}

// Accept records a declaration for (lease, gateway). It is idempotent: the same
// revision with the same digest is accepted again, after a restart (GR6c), with
// no write. A newer revision is written before Accept returns.
func (s *RevisionStore) Accept(lease uint64, gateway [32]byte, revision uint64, digest [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := pairKey{lease, gateway}
	if prev, ok := s.live[k]; ok {
		if revision == prev.revision && digest == prev.digest {
			return nil
		}
		if revision <= prev.revision {
			return ErrIngressRevision
		}
	}
	now := s.now()
	if t, ok := s.lastWrite[k]; ok && now.Sub(t) < s.minInterval {
		return ErrStoreBusy
	}
	line := fmt.Sprintf("A %d %s %d %s\n", lease, hex.EncodeToString(gateway[:]), revision, hex.EncodeToString(digest[:]))
	if _, err := s.log.WriteString(line); err != nil {
		return err
	}
	if err := s.log.Sync(); err != nil {
		return err
	}
	s.live[k] = recorded{revision: revision, digest: digest}
	s.lastWrite[k] = now
	s.lines++
	return s.maybeCompact()
}

// Last returns the recorded revision of a pair.
func (s *RevisionStore) Last(lease uint64, gateway [32]byte) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.live[pairKey{lease, gateway}]
	return r.revision, ok
}

// Forget drops every pair of a lease when the lease ends (GR6).
func (s *RevisionStore) Forget(lease uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for k := range s.live {
		if k.lease == lease {
			found = true
		}
	}
	if !found {
		return nil
	}
	if _, err := s.log.WriteString(fmt.Sprintf("L %d\n", lease)); err != nil {
		return err
	}
	if err := s.log.Sync(); err != nil {
		return err
	}
	for k := range s.live {
		if k.lease == lease {
			delete(s.live, k)
			delete(s.lastWrite, k)
		}
	}
	s.lines++
	return s.maybeCompact()
}

func (s *RevisionStore) load() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		s.lines++
		switch {
		case len(f) == 5 && f[0] == "A":
			lease, err1 := strconv.ParseUint(f[1], 10, 64)
			gw, err2 := hex.DecodeString(f[2])
			rev, err3 := strconv.ParseUint(f[3], 10, 64)
			dg, err4 := hex.DecodeString(f[4])
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(gw) != 32 || len(dg) != 32 {
				return fmt.Errorf("revision store line does not decode: %q", sc.Text())
			}
			var k pairKey
			k.lease = lease
			copy(k.gateway[:], gw)
			var d [32]byte
			copy(d[:], dg)
			s.live[k] = recorded{revision: rev, digest: d}
		case len(f) == 2 && f[0] == "L":
			lease, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				return fmt.Errorf("revision store line does not decode: %q", sc.Text())
			}
			for k := range s.live {
				if k.lease == lease {
					delete(s.live, k)
				}
			}
		default:
			return fmt.Errorf("revision store line does not decode: %q", sc.Text())
		}
	}
	return sc.Err()
}

// maybeCompact rewrites the log as one line per live pair, when it has grown.
func (s *RevisionStore) maybeCompact() error {
	if s.lines < compactAfter || s.lines < 2*len(s.live) {
		return nil
	}
	var b bytes.Buffer
	for k, r := range s.live {
		fmt.Fprintf(&b, "A %d %s %d %s\n", k.lease, hex.EncodeToString(k.gateway[:]), r.revision, hex.EncodeToString(r.digest[:]))
	}
	if err := writeAtomic(s.path, b.Bytes()); err != nil {
		return err
	}
	s.log.Close()
	log, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.log = log
	s.lines = len(s.live)
	return nil
}

func writeAtomic(path string, data []byte) error {
	dir := dirOf(path)
	tmp, err := os.CreateTemp(dir, ".rev-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[:i+1]
	}
	return "."
}
