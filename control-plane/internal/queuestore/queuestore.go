// Package queuestore is ADR-060 Stage Q1 on ADR-071: a single-node,
// non-durable-by-quorum local store for queue entries. Each (queue, producer)
// chain is a set of append-only segment files. An entry is acknowledged only
// after its record is fsynced. The store is OFF unless Config.Enabled is set.
//
// It is not replicated. Durability across nodes comes from the ADR-070 quorum
// (internal/queuequorum), which is not wired here. Nothing in this package
// talks to a Control Plane, a chain or a network.
package queuestore

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/pkg/tenantclient"
)

// Limits from ADR-071 §1-§2 and the mailbox bound.
const (
	DefaultMaxSegmentBytes = 64 << 20
	DefaultMaxQueueBytes   = 1 << 30
	DefaultRetention       = 14 * 24 * time.Hour
	MaxEntryBytes          = 256 << 10
)

var (
	ErrDisabled          = errors.New("queue store is disabled (ADR-071: off by default)")
	ErrAlreadyStored     = errors.New("already stored")
	ErrFork              = errors.New("fork: a different entry exists at this sequence")
	ErrResourceExhausted = errors.New("RESOURCE_EXHAUSTED: queue cap reached")
	ErrExpired           = errors.New("entry expired by retention")
	// ErrSkipsTip: the entry is past the next sequence, so this replica is behind (QG56).
	ErrSkipsTip = errors.New("sequence skips the tip")
	ErrNotFound = errors.New("entry not found")
	ErrCorrupt  = errors.New("segment corrupt before its tail")
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// Config controls the store. The zero value is disabled.
type Config struct {
	Enabled bool
	// StateDir holds the tip records (QG31): beside the node's key, not beside the
	// segments, so losing the queue directory does not lose the record. Empty: Dir.
	StateDir        string
	Dir             string
	MaxSegmentBytes int64
	MaxQueueBytes   int64
	Retention       time.Duration
	// Now is injected for tests. Nil means time.Now.
	Now func() time.Time
	// Consumers returns the consumer accounts the policy lists for a queue. A
	// segment is freed only after retention has passed AND every entry in it is
	// acked by every one of them (Amendment 5, "Space"). Nil or empty frees nothing.
	Consumers func(queueID []byte) [][32]byte
	// Policy reads the queue's consumers and its producers (ShortID of each composite key) in one call, so
	// both come from the same state. A producer the policy no longer lists takes no entries, so its newest
	// segment is freed too once acked and past retention. An empty producer list, or none, means
	// every chain counts as listed: an unknown policy never frees a segment for that reason.
	// When Policy is nil, Consumers and Producers are read separately.
	Policy    func(queueID []byte) (consumers, producers [][32]byte)
	Producers func(queueID []byte) [][32]byte
	// BlockHeight returns the finalized block height. Leases are measured in
	// blocks (ADR-060 §2), never in wall time. Lease calls fail without it.
	BlockHeight func() uint64
}

// TruncationReport says a tail was cut during Open. It is never silent: an
// operator must be able to see that acked data could have been lost, because a
// complete last frame with a bad checksum cannot be told apart from an acked
// record that rotted on disk.
type TruncationReport struct {
	Path         string
	Offset       int64  // byte offset the file was cut to
	LastSequence uint64 // last sequence recovered in this chain (0 if none)
	QueueID      string // hex
	Producer     string // hex
}

// Stored is one record read back from the store.
type Stored struct {
	Entry      queueentry.Entry
	Signature  []byte
	Ciphertext []byte
	RecordedAt time.Time
}

type loc struct {
	seg *segment
	off int64
	n   int64
}

type segment struct {
	path   string
	f      fsFile
	size   int64
	count  int
	newest int64 // unix seconds of the newest record
}

type chain struct {
	queueHex    string
	producerHex string
	firstSeq    uint64
	tipSeq      uint64
	tipHash     [32]byte
	locs        []loc
	segs        []*segment
	bytes       int64
	// nextFile is the number of the next segment file. It only grows: retention
	// removes the oldest files, so len(segs) is not a name nobody is using (QG41).
	nextFile uint64
}

// Store is a single-node queue store.
type Store struct {
	cfg       Config
	mu        sync.Mutex
	chains    map[string]*chain // key: queueHex/producerHex
	tips      map[string]tipRec // QG31: the durable tip per chain, from the state directory
	lost      bool              // QG31: the tips show entries this directory does not hold
	queues    map[string]int64  // queueHex -> bytes
	limits    map[string]int64  // queueHex -> most bytes this replica holds for the queue (the owner's policy)
	retention map[string]uint32 // queueHex -> retention in days the owner's policy states (SetQueueRetentionDays)
	producers map[string]int    // queueHex -> the producers the policy lists, for the segment size
	leases    map[leaseKey]*leaseState
	// freedElsewhere marks entries that three providers say are gone from their replicas (ADR-084 Amendment 5,
	// rule 4). It is kept only in memory: losing it after a restart keeps data longer, never frees it sooner.
	freedElsewhere map[freedKey]bool
	lfiles         map[string]fsFile // queueHex -> leases.log
	trunc          []TruncationReport
	closed         bool
	// freedSegments counts segments Sweep has freed since the store opened.
	freedSegments int64
	// forkSuppressed counts conflicts refused without a rejection record (fork_record.go).
	forkSuppressed int
}

// Truncations returns every tail cut during Open, in the order they happened.
// An empty result means nothing was cut.
func (s *Store) Truncations() []TruncationReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TruncationReport(nil), s.trunc...)
}

// Open loads or creates the store. It refuses to start when disabled, and
// it truncates a torn tail record in the newest segment of each chain. Any
// damage before a segment's tail is ErrCorrupt.
func Open(cfg Config) (*Store, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if cfg.Dir == "" {
		return nil, errors.New("queuestore: Dir is required")
	}
	if cfg.MaxSegmentBytes <= 0 {
		cfg.MaxSegmentBytes = DefaultMaxSegmentBytes
	}
	if cfg.MaxQueueBytes <= 0 {
		cfg.MaxQueueBytes = DefaultMaxQueueBytes
	}
	if cfg.Retention <= 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Store{cfg: cfg, chains: map[string]*chain{}, queues: map[string]int64{}, limits: map[string]int64{}, producers: map[string]int{},
		leases: map[leaseKey]*leaseState{}, lfiles: map[string]fsFile{}, tips: map[string]tipRec{},
		freedElsewhere: map[freedKey]bool{}}
	// QG121: the binding is checked before anything is read or cut. A store opened beside another state
	// folder must not repair its own files on the way to the refusal.
	if err := s.checkBinding(); err != nil {
		return nil, err
	}
	if err := s.load(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.loadLeases(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.checkTips(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func chainKey(queueID []byte, producer [32]byte) (qh, key string) {
	qh = hex.EncodeToString(queueID)
	return qh, qh + "/" + hex.EncodeToString(producer[:])
}

func (s *Store) chainDir(qh string, producer [32]byte) string {
	return filepath.Join(s.cfg.Dir, "queue", qh, hex.EncodeToString(producer[:]))
}

// Append stores one record. The caller has verified the producer signature.
// The store checks the chain rules: sequence, prev hash, identity on retry,
// fork, caps and size. A successful return means the record is fsynced.
func (s *Store) Append(e queueentry.Entry, signature, ciphertext []byte) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if len(signature)+len(ciphertext) > MaxEntryBytes {
		return fmt.Errorf("entry body is %d bytes, limit %d", len(signature)+len(ciphertext), MaxEntryBytes)
	}
	if sha256.Sum256(ciphertext) != e.CiphertextHash {
		return errors.New("ciphertext does not match ciphertext_hash")
	}
	entryHash, err := queueentry.EntryHash(e)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("queuestore: closed")
	}
	qh, key := chainKey(e.QueueID, e.ProducerKey)
	c := s.chains[key]
	if c == nil {
		c = &chain{firstSeq: 1, queueHex: qh, producerHex: hex.EncodeToString(e.ProducerKey[:])}
		s.chains[key] = c
	}
	tip := c.tipSeq
	switch {
	case e.Sequence <= tip:
		if e.Sequence < c.firstSeq {
			return ErrExpired
		}
		old, err := s.readLoc(c.locs[e.Sequence-c.firstSeq])
		if err != nil {
			return err
		}
		oldHash, err := queueentry.EntryHash(old.Entry)
		if err != nil {
			return err
		}
		if oldHash == entryHash {
			// The same entry, perhaps signed again (composite signatures are hedged):
			// no conflict, so nothing is recorded (QG19). The tip is ensured, since a
			// confirmation needs it on disk (QG31).
			if err := s.ensureTip(e.QueueID, e.ProducerKey, e.Sequence, entryHash); err != nil {
				return err
			}
			return ErrAlreadyStored
		}
		// ADR-084 S3: the conflicting entry is kept durably as the proof of the fork.
		if err := s.recordFork(old, e, signature); err != nil {
			return fmt.Errorf("%w; the rejection record was not written: %v", ErrFork, err)
		}
		return ErrFork
	case e.Sequence != tip+1:
		return fmt.Errorf("%w: sequence %d, tip %d", ErrSkipsTip, e.Sequence, tip)
	}
	if tip > 0 && e.PrevEntryHash != c.tipHash {
		return errors.New("prev_entry_hash does not match the tip")
	}

	now := s.cfg.Now()
	frame := encodeFrame(e, signature, ciphertext, now.Unix())
	limit, ok := s.limits[qh]
	if !ok {
		limit = s.cfg.MaxQueueBytes
	}
	if s.queues[qh]+int64(len(frame)) > limit {
		return fmt.Errorf("%w: this replica holds %d of its %d bytes for the queue; space comes back once every consumer has acknowledged the entries and they are past the store's retention (14 days)",
			ErrResourceExhausted, s.queues[qh], limit)
	}
	if tip == 0 {
		// QG39: the chain's first record (sequence 0) is durable before its first
		// segment exists, so a kill between the two is not a lost vote.
		if err := s.ensureTip(e.QueueID, e.ProducerKey, 0, [32]byte{}); err != nil {
			return err
		}
	}
	seg, err := s.activeSegment(c, qh, e.ProducerKey, int64(len(frame)))
	if err != nil {
		return err
	}
	off := seg.size
	if _, err := seg.f.WriteAt(frame, off); err != nil {
		_ = seg.f.Truncate(off)
		return fmt.Errorf("write record: %w", err)
	}
	if err := seg.f.Sync(); err != nil {
		_ = seg.f.Truncate(off)
		return fmt.Errorf("fsync: %w", err)
	}
	seg.size += int64(len(frame))
	seg.count++
	seg.newest = now.Unix()
	c.locs = append(c.locs, loc{seg: seg, off: off, n: int64(len(frame))})
	c.tipSeq = e.Sequence
	c.tipHash = entryHash
	c.bytes += int64(len(frame))
	s.queues[qh] += int64(len(frame))
	if err := s.ensureTip(e.QueueID, e.ProducerKey, e.Sequence, entryHash); err != nil {
		return fmt.Errorf("record tip: %w", err)
	}
	return nil
}

// Get returns the stored record for a sequence.
func (s *Store) Get(queueID []byte, producer [32]byte, sequence uint64) (Stored, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil || sequence == 0 || sequence > c.tipSeq {
		return Stored{}, ErrNotFound
	}
	if sequence < c.firstSeq {
		return Stored{}, ErrExpired
	}
	return s.readLoc(c.locs[sequence-c.firstSeq])
}

// Tip returns the highest stored sequence for a chain (0 if none).
func (s *Store) Tip(queueID []byte, producer [32]byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, key := chainKey(queueID, producer)
	if c := s.chains[key]; c != nil {
		return c.tipSeq
	}
	return 0
}

// FirstHeld returns the lowest sequence still stored for a chain (0 if none). Sequences below it were erased by
// retention or by the sweep.
func (s *Store) FirstHeld(queueID []byte, producer [32]byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, key := chainKey(queueID, producer)
	if c := s.chains[key]; c != nil && c.tipSeq > 0 {
		return c.firstSeq
	}
	return 0
}

// Sweep deletes whole sealed segments whose newest record is older than the
// retention window. The newest segment of each chain is never deleted, so the
// chain keeps its tip hash and stays appendable. It returns the number of
// segments removed.
func (s *Store) Sweep() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for key, c := range s.chains {
		cutoff := s.cutoffFor(c.queueHex)
		qid, perr := hex.DecodeString(c.queueHex)
		producer, herr := hex.DecodeString(c.producerHex)
		if perr != nil || herr != nil || len(producer) != 32 {
			continue
		}
		var pk [32]byte
		copy(pk[:], producer)
		consumers, producers := s.policy(qid)
		if len(consumers) == 0 {
			continue
		}
		unlisted := len(producers) > 0 && !containsKey(producers, pk)
		for len(c.segs) > 0 && (len(c.segs) > 1 || unlisted) && c.segs[0].newest < cutoff && s.segmentAckedByAll(c, pk, consumers) {
			seg := c.segs[0]
			// QG40: the first retained sequence is durable before the file goes, so a
			// missing oldest file is seen at open as expiry, never as a lost chain.
			if err := s.writeChainTip(qid, pk, c.tipSeq, c.tipHash, c.firstSeq+uint64(seg.count)); err != nil {
				return removed, err
			}
			if err := seg.f.Close(); err != nil {
				return removed, err
			}
			if err := fsys.Remove(seg.path); err != nil {
				return removed, err
			}
			var freed int64
			for _, l := range c.locs[:seg.count] {
				freed += l.n
			}
			for i := 0; i < seg.count; i++ {
				delete(s.freedElsewhere, freedKey{queue: c.queueHex, producer: pk, seq: c.firstSeq + uint64(i)})
			}
			c.locs = c.locs[seg.count:]
			c.firstSeq += uint64(seg.count)
			c.bytes -= freed
			qh := strings.SplitN(key, "/", 2)[0]
			s.queues[qh] -= freed
			c.segs = c.segs[1:]
			removed++
			s.freedSegments++
		}
	}
	removed += s.sweepForkRecords(s.cutoffFor(""))
	return removed, nil
}

// policy reads a queue's consumers and producers. See Config.Policy.
func (s *Store) policy(qid []byte) (consumers, producers [][32]byte) {
	if s.cfg.Policy != nil {
		return s.cfg.Policy(qid)
	}
	if s.cfg.Consumers != nil {
		consumers = s.cfg.Consumers(qid)
	}
	if s.cfg.Producers != nil {
		producers = s.cfg.Producers(qid)
	}
	return consumers, producers
}

// containsKey reports whether key is in keys.
func containsKey(keys [][32]byte, key [32]byte) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

// segmentAckedByAll reports whether every entry in the oldest segment of c is
// acked by every consumer on the policy's list. It reads only the lease records
// this store has written, so a free needs an ack that the store verified.
func (s *Store) segmentAckedByAll(c *chain, producer [32]byte, consumers [][32]byte) bool {
	seg := c.segs[0]
	qh := c.queueHex
	for i := 0; i < seg.count; i++ {
		seq := c.firstSeq + uint64(i)
		if s.freedElsewhere[freedKey{queue: qh, producer: producer, seq: seq}] {
			continue
		}
		for _, con := range consumers {
			st := s.leases[leaseKey{queue: qh, producer: producer, consumer: con, seq: seq}]
			if st == nil || (!st.acked && !st.dead) {
				return false
			}
		}
	}
	return true
}

// FreedSegments returns how many segments Sweep has freed since the store opened.
func (s *Store) FreedSegments() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.freedSegments
}

// Close releases every file handle.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for _, c := range s.chains {
		for _, seg := range c.segs {
			if seg.f != nil {
				_ = seg.f.Close()
			}
		}
	}
	for _, f := range s.lfiles {
		_ = f.Close()
	}
}

// activeSegment returns the newest segment with room for n more bytes,
// rotating to a new file when it is full.
func (s *Store) activeSegment(c *chain, qh string, producer [32]byte, n int64) (*segment, error) {
	if len(c.segs) > 0 {
		last := c.segs[len(c.segs)-1]
		if last.size+n <= s.segmentLimit(qh) || last.count == 0 {
			return last, nil
		}
	}
	dir := s.chainDir(qh, producer)
	if err := mkdirDurable(dir); err != nil {
		return nil, err
	}
	if c.nextFile == 0 {
		c.nextFile = 1
	}
	path := filepath.Join(dir, fmt.Sprintf("%08d.log", c.nextFile))
	c.nextFile++
	f, err := fsys.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	// The new file's name must be durable before any record is acked in it.
	if err := syncDir(dir); err != nil {
		_ = f.Close()
		return nil, err
	}
	seg := &segment{path: path, f: f}
	c.segs = append(c.segs, seg)
	return seg, nil
}

// segmentLimit is the most bytes one segment of a queue holds. A segment is a quarter of the queue's size per
// producer (ADR-060 Amendment 8), at most the configured maximum and at least minSegmentBytes. A queue smaller than one configured segment would
// otherwise keep its only segment for ever, and an acked queue would stay full. The newest segment of each
// producer's chain is never freed, so the bytes it keeps are at most a quarter of the queue per producer.
func (s *Store) segmentLimit(qh string) int64 {
	max := s.cfg.MaxSegmentBytes
	if lim := s.limits[qh]; lim > 0 {
		p := int64(s.producers[qh])
		if p < 1 {
			p = 1
		}
		// A quarter of the size per producer: with P producers at most P newest segments stay, and
		// there is always room for two entries.
		sized := lim / (4 * p)
		if sized < minSegmentBytes {
			sized = minSegmentBytes
		}
		if sized < max {
			max = sized
		}
	}
	return max
}

const minSegmentBytes = 64 << 10

func (s *Store) readLoc(l loc) (Stored, error) {
	buf := make([]byte, l.n)
	if _, err := l.seg.f.ReadAt(buf, l.off); err != nil && err != io.EOF {
		return Stored{}, err
	}
	rec, err := decodeFrame(buf)
	if err != nil {
		return Stored{}, err
	}
	return rec, nil
}

// load rebuilds every chain from its segment files.
func (s *Store) load() error {
	root := filepath.Join(s.cfg.Dir, "queue")
	qdirs, err := fsys.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, qd := range qdirs {
		pdirs, err := fsys.ReadDir(filepath.Join(root, qd.Name()))
		if err != nil {
			return err
		}
		for _, pd := range pdirs {
			if !pd.IsDir() {
				continue // leases.log and other queue-level files
			}
			if err := s.loadChain(qd.Name(), pd.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) loadChain(qh, ph string) error {
	queueID, err := hex.DecodeString(qh)
	if err != nil {
		return fmt.Errorf("queue dir %q: %w", qh, err)
	}
	pkb, err := hex.DecodeString(ph)
	if err != nil || len(pkb) != 32 {
		return fmt.Errorf("producer dir %q is not a 32-byte key", ph)
	}
	var producer [32]byte
	copy(producer[:], pkb)
	dir := filepath.Join(s.cfg.Dir, "queue", qh, ph)
	names, err := fsys.ReadDir(dir)
	if err != nil {
		return err
	}
	var files []string
	for _, n := range names {
		if !n.IsDir() && strings.HasSuffix(n.Name(), ".log") {
			files = append(files, n.Name())
		}
	}
	sort.Strings(files)
	_, key := chainKey(queueID, producer)
	c := &chain{firstSeq: 1, queueHex: qh, producerHex: ph}
	s.chains[key] = c
	for i, name := range files {
		last := i == len(files)-1
		seg, err := s.loadSegment(c, filepath.Join(dir, name), last)
		if err != nil {
			return err
		}
		c.segs = append(c.segs, seg)
		s.queues[qh] += seg.size
		var n uint64
		if _, err := fmt.Sscanf(name, "%08d.log", &n); err == nil && n >= c.nextFile {
			c.nextFile = n + 1
		}
	}
	if len(c.segs) == 0 {
		delete(s.chains, key)
	}
	return nil
}

// loadSegment scans one segment, verifying each record. A bad frame in the
// newest segment is a torn tail and is truncated. Anywhere else it is
// ErrCorrupt.
func (s *Store) loadSegment(c *chain, path string, last bool) (*segment, error) {
	f, err := fsys.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	data, err := readWhole(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	seg := &segment{path: path, f: f}
	var off int64
	for off < int64(len(data)) {
		rec, n, err := parseFrame(data[off:])
		chainErr := false
		if err == nil {
			// A frame that parses but breaks the chain (a file before it is missing,
			// or it was written over) is damage, not a torn write (QG43): it is never
			// cut, even when it ends exactly at EOF.
			if err = s.verifyNext(c, rec); err != nil {
				chainErr = true
			}
		}
		if err != nil {
			// A torn write leaves a prefix: the frame is either short, or it is
			// the last bytes of the newest segment. Anything else is damage, and
			// records after it must not be silently dropped.
			if last && !chainErr && isTornTail(data[off:]) {
				if terr := f.Truncate(off); terr != nil {
					_ = f.Close()
					return nil, terr
				}
				s.trunc = append(s.trunc, TruncationReport{
					Path: path, Offset: off, LastSequence: c.tipSeq,
					QueueID: c.queueHex, Producer: c.producerHex,
				})
				break
			}
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s at byte %d: %v", ErrCorrupt, path, off, err)
		}
		hash, _ := queueentry.EntryHash(rec.Entry)
		if c.tipSeq == 0 {
			c.firstSeq = rec.Entry.Sequence
		}
		c.tipSeq = rec.Entry.Sequence
		c.tipHash = hash
		c.locs = append(c.locs, loc{seg: seg, off: off, n: int64(n)})
		seg.count++
		seg.newest = rec.RecordedAt.Unix()
		c.bytes += int64(n)
		off += int64(n)
	}
	seg.size = off
	return seg, nil
}

// isTornTail reports whether a bad frame at the start of rest can be a torn
// write: it is short (the header or body runs past EOF), or it is complete
// and ends exactly at EOF. A frame with a bad CRC or chain rule that is
// followed by more bytes is damage, not a torn tail.
func isTornTail(rest []byte) bool {
	if len(rest) < 4 {
		return true
	}
	bl := int(binary.BigEndian.Uint32(rest))
	if bl > 2*MaxEntryBytes+1024 {
		return false // an impossible length is damage, not a prefix
	}
	need := 4 + bl + 4
	if len(rest) < need {
		return true
	}
	return len(rest) == need
}

// verifyNext applies the chain rules to a record read from disk.
func (s *Store) verifyNext(c *chain, rec Stored) error {
	if err := rec.Entry.Validate(); err != nil {
		return err
	}
	if sha256.Sum256(rec.Ciphertext) != rec.Entry.CiphertextHash {
		return errors.New("ciphertext does not match ciphertext_hash")
	}
	if c.tipSeq == 0 {
		return nil
	}
	if rec.Entry.Sequence != c.tipSeq+1 {
		return fmt.Errorf("sequence %d follows %d", rec.Entry.Sequence, c.tipSeq)
	}
	if rec.Entry.PrevEntryHash != c.tipHash {
		return errors.New("prev_entry_hash does not match the tip")
	}
	return nil
}

// encodeFrame: be_u32(len body) ++ body ++ be_u32(crc32c body).
// body: be_u32+queue_id, producer(32), be_u64 seq, prev(32), be_u32+group,
// payload_hash(32), ciphertext_hash(32), be_u64 deadline, be_u32+signature,
// be_u32+ciphertext, be_u64 recorded_unix.
func encodeFrame(e queueentry.Entry, sig, ct []byte, recorded int64) []byte {
	var body []byte
	body = appendBytes32(body, e.QueueID)
	body = append(body, e.ProducerKey[:]...)
	body = binary.BigEndian.AppendUint64(body, e.Sequence)
	body = append(body, e.PrevEntryHash[:]...)
	body = appendBytes32(body, e.Group)
	body = append(body, e.PayloadHash[:]...)
	body = append(body, e.CiphertextHash[:]...)
	body = binary.BigEndian.AppendUint64(body, e.Deadline)
	body = appendBytes32(body, sig)
	body = appendBytes32(body, ct)
	body = binary.BigEndian.AppendUint64(body, uint64(recorded))
	out := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	out = append(out, body...)
	return binary.BigEndian.AppendUint32(out, crc32.Checksum(body, crcTable))
}

func appendBytes32(dst, v []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(v)))
	return append(dst, v...)
}

// parseFrame reads one frame from the start of b. It returns the record and
// the frame length. A short or bad-CRC frame is an error.
func parseFrame(b []byte) (Stored, int, error) {
	if len(b) < 4 {
		return Stored{}, 0, errors.New("short frame header")
	}
	bl := int(binary.BigEndian.Uint32(b))
	if bl > 2*MaxEntryBytes+1024 || len(b) < 4+bl+4 {
		return Stored{}, 0, errors.New("short or oversize frame")
	}
	body := b[4 : 4+bl]
	if crc32.Checksum(body, crcTable) != binary.BigEndian.Uint32(b[4+bl:]) {
		return Stored{}, 0, errors.New("crc mismatch")
	}
	rec, err := decodeBody(body)
	if err != nil {
		return Stored{}, 0, err
	}
	return rec, 4 + bl + 4, nil
}

func decodeFrame(b []byte) (Stored, error) {
	rec, _, err := parseFrame(b)
	return rec, err
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || len(r.b) < n {
		r.err = errors.New("truncated body")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u32() uint32 {
	v := r.take(4)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *reader) u64() uint64 {
	v := r.take(8)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint64(v)
}

func (r *reader) bytes32() []byte {
	n := int(r.u32())
	if n > MaxEntryBytes+1024 {
		r.err = errors.New("field too long")
		return nil
	}
	v := r.take(n)
	return append([]byte(nil), v...)
}

func (r *reader) fixed32() (out [32]byte) {
	copy(out[:], r.take(32))
	return out
}

func decodeBody(body []byte) (Stored, error) {
	r := &reader{b: body}
	var st Stored
	st.Entry.QueueID = r.bytes32()
	st.Entry.ProducerKey = r.fixed32()
	st.Entry.Sequence = r.u64()
	st.Entry.PrevEntryHash = r.fixed32()
	st.Entry.Group = r.bytes32()
	st.Entry.PayloadHash = r.fixed32()
	st.Entry.CiphertextHash = r.fixed32()
	st.Entry.Deadline = r.u64()
	st.Signature = r.bytes32()
	st.Ciphertext = r.bytes32()
	st.RecordedAt = time.Unix(int64(r.u64()), 0)
	if r.err != nil {
		return Stored{}, r.err
	}
	if len(r.b) != 0 {
		return Stored{}, errors.New("trailing bytes in record")
	}
	return st, nil
}

// mkdirDurable creates dir and its missing parents, then fsyncs each parent
// that gained an entry, so the directory itself survives a crash.
func mkdirDurable(dir string) error {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := fsys.Stat(d); err == nil {
			break
		}
		missing = append(missing, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	if err := fsys.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, d := range missing {
		if err := syncDir(filepath.Dir(d)); err != nil {
			return err
		}
	}
	return nil
}

// syncDir fsyncs a directory, so a created or renamed entry in it is durable.
func syncDir(dir string) error {
	return fsys.SyncDir(dir)
}

// Chain returns every retained record of one producer's chain, in sequence
// order. After retention the first retained sequence may be above 1.
func (s *Store) Chain(queueID []byte, producer [32]byte) ([]Stored, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil {
		return nil, nil
	}
	out := make([]Stored, 0, len(c.locs))
	for _, l := range c.locs {
		rec, err := s.readLoc(l)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// readWhole reads a file's full contents through the file layer.
func readWhole(f fsFile) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, fi.Size())
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// SetQueueProducers records how many producers the queue's policy lists, which sets its segment size.
func (s *Store) SetQueueProducers(queueID []byte, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.producers == nil {
		s.producers = map[string]int{}
	}
	s.producers[hex.EncodeToString(queueID)] = n
}

// SetQueueLimit sets the most bytes this replica holds for a queue: the owner's size from the signed policy.
// A lower limit stops new entries only; entries already stored are never deleted for it.
func (s *Store) SetQueueLimit(queueID []byte, max int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.limits[hex.EncodeToString(queueID)] = max
}

// QueueBytes is what this replica stores for a queue, in bytes.
func (s *Store) QueueBytes(queueID []byte) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queues[hex.EncodeToString(queueID)]
}

// maxRetentionDays caps what a policy may state: 14 days is the default and the maximum of ADR-060 Q3 and ADR-071
// section 2. A longer one needs a storage-cost decision and an erasure review first. A bundle that was signed with
// more is still served, with 14 days as before.
const maxRetentionDays = tenantclient.MaxRetentionDays

// SetQueueRetentionDays sets how long this replica keeps a queue's acknowledged entries, from the owner's
// policy (ADR-060 retention). A change applies at the next sweep: a shorter window frees only what every
// reader has acknowledged, and a longer one does not bring freed entries back. Zero leaves the default.
func (s *Store) SetQueueRetentionDays(queueID []byte, days uint32) {
	if days == 0 {
		return
	}
	days = min(days, maxRetentionDays)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retention == nil {
		s.retention = map[string]uint32{}
	}
	s.retention[hex.EncodeToString(queueID)] = days
}

// cutoffFor is the newest-entry time before which a queue's segments may be freed: its policy's retention,
// or the store's default for a queue without one. An empty queue id gives the default (fork records).
func (s *Store) cutoffFor(qh string) int64 {
	keep := s.cfg.Retention
	if days, ok := s.retention[qh]; ok {
		keep = time.Duration(days) * 24 * time.Hour
	}
	return s.cfg.Now().Add(-keep).Unix()
}
