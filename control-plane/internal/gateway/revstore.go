package gateway

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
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

// ErrStoreLocked is returned when another process holds the store (GR6d).
var ErrStoreLocked = errors.New("revision store is held by another process")

// ErrStoreBroken is returned once a write failed in a way the store cannot undo.
// The gateway must be restarted; the store then reloads what is on disk.
var ErrStoreBroken = errors.New("revision store is broken: restart the gateway")

// DefaultMinWriteInterval is the refill time of a pair's write allowance
// (proposed: 10 s). A pair may write DefaultWriteBurst times at once, then once
// per interval. A newer revision is in memory at once, so a withdrawal closes its
// route immediately; a write that is over the allowance waits for a timer.
const DefaultMinWriteInterval = 10 * time.Second

// DefaultWriteBurst is how many writes one pair may make at once: a normal
// withdrawal is written at once, and only a flood waits.
const DefaultWriteBurst = 3

// timerFunc runs f after d and returns a stop function. The store uses it for
// the deferred flush; tests replace it with a fake clock's timer.
type timerFunc func(d time.Duration, f func()) (stop func())

func systemTimer(d time.Duration, f func()) func() {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

// bucket is one pair's write allowance: tokens refill at one per interval, up to
// the burst.
type bucket struct {
	tokens float64
	last   time.Time
}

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
//
// Crash semantics: a revision that is only in memory (inside the write interval)
// is lost on a crash, so the previous declaration is accepted again after a
// restart until its own expiry. That window is at most one write interval per pair.
type RevisionStore struct {
	mu          sync.Mutex
	path        string
	lock        *os.File
	log         *os.File
	live        map[pairKey]recorded
	dirty       map[pairKey]struct{} // in memory, not yet on disk
	buckets     map[pairKey]*bucket
	lines       int
	minInterval time.Duration
	burst       int
	now         func() time.Time
	schedule    timerFunc
	stopTimer   func()
	timerArmed  bool
	closed      bool
	broken      bool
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
		path: path, lock: lock, live: map[pairKey]recorded{}, dirty: map[pairKey]struct{}{},
		buckets: map[pairKey]*bucket{}, minInterval: DefaultMinWriteInterval,
		burst: DefaultWriteBurst, now: now, schedule: systemTimer,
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

// Close writes every revision still in memory, stops the timer, and releases the
// log and the lock.
func (s *RevisionStore) Close() error {
	s.mu.Lock()
	if !s.closed && !s.broken {
		for k := range s.dirty {
			if err := s.writeLocked(k); err != nil {
				log.Printf("gateway: revision store close could not write: %v", err)
				break
			}
		}
	}
	if s.stopTimer != nil {
		s.stopTimer()
		s.stopTimer = nil
	}
	s.closed = true
	s.mu.Unlock()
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
// revision with the same digest is accepted again, with no write (GR6c). A newer
// revision is in memory before Accept returns, so it takes effect at once. It is
// written now while the pair has allowance, and otherwise by the timer or at Close.
func (s *RevisionStore) Accept(lease uint64, gateway [32]byte, revision uint64, digest [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken || s.closed {
		return ErrStoreBroken
	}
	k := pairKey{lease, gateway}
	prev, had := s.live[k]
	if had {
		if revision == prev.revision && digest == prev.digest {
			return nil
		}
		if revision <= prev.revision {
			return ErrIngressRevision
		}
	}
	now := s.now()
	s.live[k] = recorded{revision: revision, digest: digest}
	if !s.takeToken(k, now) {
		s.dirty[k] = struct{}{}
		s.armTimerLocked(now)
		return nil
	}
	if err := s.writeLocked(k); err != nil {
		if had {
			s.live[k] = prev
		} else {
			delete(s.live, k)
		}
		return err
	}
	return nil
}

// takeToken spends one write from the pair's allowance, refilled at one per
// interval up to the burst. A zero interval disables the limit.
func (s *RevisionStore) takeToken(k pairKey, now time.Time) bool {
	if s.minInterval <= 0 {
		return true
	}
	b := s.buckets[k]
	if b == nil {
		b = &bucket{tokens: float64(s.burst), last: now}
		s.buckets[k] = b
	}
	elapsed := now.Sub(b.last)
	b.tokens += float64(elapsed) / float64(s.minInterval)
	if b.tokens > float64(s.burst) {
		b.tokens = float64(s.burst)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// armTimerLocked schedules one flush for the pair that gets its next write
// allowance first. Nothing depends on a caller calling FlushDue.
func (s *RevisionStore) armTimerLocked(now time.Time) {
	if s.timerArmed || len(s.dirty) == 0 || s.minInterval <= 0 {
		return
	}
	var wait time.Duration = -1
	for k := range s.dirty {
		b := s.buckets[k]
		need := time.Duration(0)
		if b != nil && b.tokens < 1 {
			need = time.Duration((1 - b.tokens) * float64(s.minInterval))
		}
		if wait < 0 || need < wait {
			wait = need
		}
	}
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	s.timerArmed = true
	s.stopTimer = s.schedule(wait, s.onTimer)
}

// onTimer is the scheduled flush. It runs FlushDue under the lock and re-arms
// itself while a pair is still waiting.
func (s *RevisionStore) onTimer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.timerArmed = false
	s.stopTimer = nil
	if s.closed || s.broken {
		return
	}
	if err := s.flushDueLocked(); err != nil {
		log.Printf("gateway: revision store write failed: %v", err)
	}
}

// FlushDue writes, for every pair with a revision in memory and an allowance
// left, the newest one. The timer does the same on its own; this is for callers
// that want it done now.
func (s *RevisionStore) FlushDue() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return ErrStoreBroken
	}
	return s.flushDueLocked()
}

func (s *RevisionStore) flushDueLocked() error {
	now := s.now()
	var first error
	for k := range s.dirty {
		if !s.takeToken(k, now) {
			continue
		}
		if err := s.writeLocked(k); err != nil && first == nil {
			first = err
		}
	}
	s.armTimerLocked(now)
	return first
}

// writeLocked appends the newest revision of k to the log and syncs it. A failed
// write leaves the file in an unknown state, so the store becomes broken rather
// than appending after a partial line.
func (s *RevisionStore) writeLocked(k pairKey) error {
	r := s.live[k]
	line := fmt.Sprintf("A %d %s %d %s\n", k.lease, hex.EncodeToString(k.gateway[:]), r.revision, hex.EncodeToString(r.digest[:]))
	if _, err := s.log.WriteString(line); err != nil {
		s.broken = true
		return err
	}
	if err := s.log.Sync(); err != nil {
		s.broken = true
		return err
	}
	s.lines++
	delete(s.dirty, k)
	if err := s.maybeCompact(); err != nil {
		// The revision is on disk. The compaction is retried at the next write,
		// since the same size condition still holds then.
		log.Printf("gateway: revision store compaction failed, retried at the next write: %v", err)
	}
	return nil
}

// Last returns the recorded revision of a pair, including one not yet on disk.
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
	if s.broken {
		return ErrStoreBroken
	}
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
		s.broken = true
		return err
	}
	if err := s.log.Sync(); err != nil {
		s.broken = true
		return err
	}
	for k := range s.live {
		if k.lease == lease {
			delete(s.live, k)
			delete(s.buckets, k)
			delete(s.dirty, k)
		}
	}
	s.lines++
	if err := s.maybeCompact(); err != nil {
		log.Printf("gateway: revision store compaction failed, retried at the next write: %v", err)
	}
	return nil
}

// load reads the log. An unterminated final line is a write cut short by a crash:
// it was never acknowledged, so it is truncated and the rest loads. A damaged line
// anywhere else fails the load.
func (s *RevisionStore) load() error {
	raw, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	data := raw
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		cut := bytes.LastIndexByte(raw, '\n') + 1
		if err := os.Truncate(s.path, int64(cut)); err != nil {
			return err
		}
		data = raw[:cut]
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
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

// maybeCompact rewrites the log as one line per live pair, when it has grown. The
// snapshot holds the newest revision of every pair, so it also writes every
// pending revision in memory.
func (s *RevisionStore) maybeCompact() error {
	if s.lines < compactAfter || s.lines < 2*len(s.live) {
		return nil
	}
	var b bytes.Buffer
	for k, r := range s.live {
		fmt.Fprintf(&b, "A %d %s %d %s\n", k.lease, hex.EncodeToString(k.gateway[:]), r.revision, hex.EncodeToString(r.digest[:]))
	}
	// Before the rename nothing has changed, so a failure here is only a retry.
	if err := writeAtomic(s.path, b.Bytes()); err != nil {
		return err
	}
	// After the rename the old handle points at the replaced file. Appending to it
	// would lose lines, so the store is broken until it is reopened.
	s.log.Close()
	log, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.broken = true
		return err
	}
	s.log = log
	s.lines = len(s.live)
	for k := range s.dirty {
		delete(s.dirty, k)
	}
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
