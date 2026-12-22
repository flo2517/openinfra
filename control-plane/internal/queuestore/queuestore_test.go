package queuestore

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func cfg(dir string, c *clock) Config {
	return Config{Enabled: true, Dir: dir, MaxSegmentBytes: 1 << 20, Now: c.now}
}

var queueID = []byte("q-store")

func producer() [32]byte {
	var p [32]byte
	p[0] = 9
	return p
}

// seq builds n chained records. Ciphertext hash always matches the ciphertext.
func seq(t *testing.T, from, n int, prev [32]byte) ([]queueentry.Entry, [][]byte, [][]byte) {
	t.Helper()
	var es []queueentry.Entry
	var cts, sigs [][]byte
	for i := 0; i < n; i++ {
		ct := []byte{byte(from + i), 'c', 't'}
		e := queueentry.Entry{QueueID: queueID, ProducerKey: producer(), Sequence: uint64(from + i), PrevEntryHash: prev,
			Group: []byte("g"), PayloadHash: [32]byte{byte(from + i)}, CiphertextHash: sha256.Sum256(ct), Deadline: 500}
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
		cts = append(cts, ct)
		sigs = append(sigs, []byte{'s', byte(from + i)})
		prev = h
	}
	return es, cts, sigs
}

func appendAll(t *testing.T, s *Store, es []queueentry.Entry, cts, sigs [][]byte) {
	t.Helper()
	for i := range es {
		if err := s.Append(es[i], sigs[i], cts[i]); err != nil {
			t.Fatalf("append %d: %v", es[i].Sequence, err)
		}
	}
}

func TestDisabledByDefault(t *testing.T) {
	if _, err := Open(Config{Dir: t.TempDir()}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestAppendGetAndRestartKeepsAcked(t *testing.T) { // S1 (clean restart)
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	es, cts, sigs := seq(t, 1, 5, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	s2, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if tip := s2.Tip(queueID, producer()); tip != 5 {
		t.Fatalf("tip after restart: want 5, got %d", tip)
	}
	got, err := s2.Get(queueID, producer(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Ciphertext, cts[2]) || !bytes.Equal(got.Signature, sigs[2]) {
		t.Fatal("record 3 not returned intact after restart")
	}
}

func TestIdempotentRetryAndFork(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	if err := s.Append(es[0], sigs[0], cts[0]); !errors.Is(err, ErrAlreadyStored) {
		t.Fatalf("identical retry: want ErrAlreadyStored, got %v", err)
	}
	fork := es[0]
	fork.PayloadHash[0] ^= 1
	if err := s.Append(fork, sigs[0], cts[0]); !errors.Is(err, ErrFork) {
		t.Fatalf("fork: want ErrFork, got %v", err)
	}
}

func TestChainRulesRefuseGapAndBrokenLink(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 2, [32]byte{})
	appendAll(t, s, es[:1], cts[:1], sigs[:1])
	if err := s.Append(es[1], sigs[1], cts[1]); err != nil {
		t.Fatal(err)
	}
	gap := es[1]
	gap.Sequence = 4
	if err := s.Append(gap, sigs[1], cts[1]); err == nil {
		t.Error("a gap must be refused")
	}
	broken, bcts, bsigs := seq(t, 3, 1, [32]byte{1})
	if err := s.Append(broken[0], bsigs[0], bcts[0]); err == nil {
		t.Error("a broken prev link must be refused")
	}
}

func TestTornTailTruncatedOnOpen(t *testing.T) { // S2
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	seg := onlySegment(t, dir)
	f, _ := os.OpenFile(seg, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.Write([]byte{0, 0, 1, 0, 0xde, 0xad}) // a partial frame
	_ = f.Close()

	s2, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatalf("torn tail should be truncated, got %v", err)
	}
	defer s2.Close()
	if tip := s2.Tip(queueID, producer()); tip != 3 {
		t.Fatalf("want tip 3 after truncation, got %d", tip)
	}
	if _, err := s2.Get(queueID, producer(), 3); err != nil {
		t.Fatalf("record 3 lost: %v", err)
	}
}

func TestCorruptionBeforeTailRefusesToOpen(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 100 // force several segments
	s, _ := Open(cf)
	es, cts, sigs := seq(t, 1, 6, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	segs := allSegments(t, dir)
	if len(segs) < 2 {
		t.Fatalf("want several segments, got %d", len(segs))
	}
	b, _ := os.ReadFile(segs[0])
	b[10] ^= 0xff
	_ = os.WriteFile(segs[0], b, 0o600)
	if _, err := Open(cf); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func TestRotationRebuildsIndex(t *testing.T) { // S3
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	s, _ := Open(cf)
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	before := map[uint64][]byte{}
	for _, e := range es {
		got, _ := s.Get(queueID, producer(), e.Sequence)
		before[e.Sequence] = got.Ciphertext
	}
	s.Close()
	if n := len(allSegments(t, dir)); n < 3 {
		t.Fatalf("want rotation into several segments, got %d", n)
	}
	s2, err := Open(cf)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for seqNo, ct := range before {
		got, err := s2.Get(queueID, producer(), seqNo)
		if err != nil || !bytes.Equal(got.Ciphertext, ct) {
			t.Fatalf("seq %d differs after rebuild: %v", seqNo, err)
		}
	}
}

// ackAll has each consumer receive and ack every entry of the chain on this store.
func ackAll(t *testing.T, s *Store, consumers ...[32]byte) {
	t.Helper()
	for _, con := range consumers {
		for i := 0; i < 10; i++ {
			st, err := s.Receive(queueID, producer(), con, 10, 3)
			if err != nil {
				t.Fatal(err)
			}
			if err := ackAt(t, s, queueID, producer(), con, st.Entry.Sequence); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRetentionDeletesOldSealedSegmentsOnly(t *testing.T) { // S4
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)

	c.t = c.t.Add(48 * time.Hour)
	removed, err := s.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if removed == 0 {
		t.Fatal("expected old sealed segments to be removed")
	}
	if _, err := s.Get(queueID, producer(), 1); !errors.Is(err, ErrExpired) {
		t.Fatalf("seq 1 should be expired, got %v", err)
	}
	if _, err := s.Get(queueID, producer(), 10); err != nil {
		t.Fatalf("newest record must survive: %v", err)
	}
	// The chain stays appendable from its tip.
	next, nct, nsig := seq(t, 11, 1, es[9].PrevEntryHash)
	h, _ := queueentry.EntryHash(es[9])
	next[0].PrevEntryHash = h
	if err := s.Append(next[0], nsig[0], nct[0]); err != nil {
		t.Fatalf("append after sweep: %v", err)
	}
}

func TestQueueCapRefusesWithoutWriting(t *testing.T) { // S5
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxQueueBytes = 120
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	var refused bool
	for i := range es {
		if err := s.Append(es[i], sigs[i], cts[i]); errors.Is(err, ErrResourceExhausted) {
			refused = true
			break
		}
	}
	if !refused {
		t.Fatal("cap never refused an append")
	}
	tip := s.Tip(queueID, producer())
	if _, err := s.Get(queueID, producer(), tip+1); !errors.Is(err, ErrNotFound) {
		t.Fatal("a refused append must not leave a record")
	}
}

func TestOversizeRefusedBeforeWrite(t *testing.T) { // S6
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	big := make([]byte, MaxEntryBytes+1)
	es, _, sigs := seq(t, 1, 1, [32]byte{})
	es[0].CiphertextHash = sha256.Sum256(big)
	if err := s.Append(es[0], sigs[0], big); err == nil {
		t.Fatal("oversize entry must be refused")
	}
	if n := len(allSegments(t, dir)); n != 0 {
		t.Fatalf("refused entry left %d segment(s)", n)
	}
}

func onlySegment(t *testing.T, dir string) string {
	t.Helper()
	segs := allSegments(t, dir)
	if len(segs) != 1 {
		t.Fatalf("want 1 segment, got %d", len(segs))
	}
	return segs[0]
}

func allSegments(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".log" {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// A damaged frame in the middle of the newest segment is not a torn tail. The
// valid records after it were acked, so the store must refuse to open and must
// not truncate them away.
func TestMidFileDamageIsNotTruncated(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	seg := onlySegment(t, dir)
	before, _ := os.ReadFile(seg)
	// Flip a byte inside record 2's body. Records 2 and 3 are fully present.
	_, n1, err := parseFrame(before)
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), before...)
	damaged[n1+10] ^= 0xff
	if err := os.WriteFile(seg, damaged, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(cfg(dir, c)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt for mid-file damage, got %v", err)
	}
	after, _ := os.ReadFile(seg)
	if len(after) != len(damaged) {
		t.Fatalf("damaged segment was truncated from %d to %d bytes; acked records were dropped", len(damaged), len(after))
	}
}

// The segment's directory entry is fsynced at creation. The fsync itself cannot
// be observed from a test, so this checks that the call succeeds on a real
// segment directory.
func TestNewSegmentDirIsSynced(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	defer s.Close()
	es, cts, sigs := seq(t, 1, 1, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	seg := onlySegment(t, dir)
	if err := syncDir(filepath.Dir(seg)); err != nil {
		t.Fatalf("segment directory does not sync: %v", err)
	}
}

// A truncation is reported with its path, the byte offset it was cut to, and
// the last sequence recovered. Nothing is cut silently.
func TestTruncationIsReported(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	seg := onlySegment(t, dir)
	good, _ := os.ReadFile(seg)
	f, _ := os.OpenFile(seg, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.Write([]byte{0, 0, 1, 0, 0xde, 0xad}) // a partial frame after record 3
	_ = f.Close()

	s2, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	reps := s2.Truncations()
	if len(reps) != 1 {
		t.Fatalf("want 1 truncation report, got %d", len(reps))
	}
	r := reps[0]
	if r.Path != seg || r.Offset != int64(len(good)) || r.LastSequence != 3 {
		t.Fatalf("report %+v: want path %s, offset %d, last seq 3", r, seg, len(good))
	}
}

// A complete last frame with a bad checksum at EOF is also cut, and the report
// names the frame it cut: its offset is the start of that frame, and the last
// recovered sequence is the one before it.
func TestBadChecksumAtEOFIsReportedNotSilent(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	s, _ := Open(cfg(dir, c))
	es, cts, sigs := seq(t, 1, 3, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	s.Close()

	seg := onlySegment(t, dir)
	b, _ := os.ReadFile(seg)
	// Start of record 3 = total length minus its frame length.
	_, n1, _ := parseFrame(b)
	_, n2, _ := parseFrame(b[n1:])
	start := n1 + n2
	b[len(b)-1] ^= 0xff // break record 3's checksum; it ends exactly at EOF
	if err := os.WriteFile(seg, b, 0o600); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(cfg(dir, c))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	reps := s2.Truncations()
	if len(reps) != 1 || reps[0].Offset != int64(start) || reps[0].LastSequence != 2 {
		t.Fatalf("want one report at offset %d with last seq 2, got %+v", start, reps)
	}
	if _, err := s2.Get(queueID, producer(), 3); !errors.Is(err, ErrNotFound) {
		t.Fatal("the cut record must not be served")
	}
}

// Amendment 5, "Space": an unacked entry keeps its segment, however old.
func TestRetentionKeepsUnackedSegments(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{{21}} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	c.t = c.t.Add(48 * time.Hour)
	if removed, err := s.Sweep(); err != nil || removed != 0 {
		t.Fatalf("no consumer acked: removed %d segments (%v), want 0", removed, err)
	}
	if _, err := s.Get(queueID, producer(), 1); err != nil {
		t.Fatalf("unacked entry 1 must survive retention: %v", err)
	}
}

// Amendment 5, "Space": one consumer's ack is not enough when the policy lists two.
func TestRetentionNeedsEveryListedConsumerToAck(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	a, b := [32]byte{21}, [32]byte{22}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{a, b} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, a)
	c.t = c.t.Add(48 * time.Hour)
	if removed, _ := s.Sweep(); removed != 0 {
		t.Fatalf("only one of two consumers acked: removed %d, want 0", removed)
	}
	ackAll(t, s, b)
	if removed, _ := s.Sweep(); removed == 0 {
		t.Fatal("both consumers acked and retention passed: the segment must be freed")
	}
}

// Amendment 5, "Space": without a consumer list, nothing is freed.
func TestRetentionFreesNothingWithoutAConsumerList(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	c.t = c.t.Add(48 * time.Hour)
	if removed, _ := s.Sweep(); removed != 0 {
		t.Fatalf("no consumer list: removed %d, want 0", removed)
	}
}

// The freed-segment count is what the node reports: it rises by exactly the
// segments a sweep frees and stays put when nothing is freed.
func TestFreedSegmentsCountsEachFree(t *testing.T) {
	dir, c := t.TempDir(), &clock{time.Unix(1_000_000, 0)}
	cf := cfg(dir, c)
	cf.MaxSegmentBytes = 200
	cf.Retention = 24 * time.Hour
	con := [32]byte{21}
	cf.Consumers = func([]byte) [][32]byte { return [][32]byte{con} }
	cf.BlockHeight = func() uint64 { return 100 }
	s, _ := Open(cf)
	defer s.Close()
	es, cts, sigs := seq(t, 1, 10, [32]byte{})
	appendAll(t, s, es, cts, sigs)
	ackAll(t, s, con)
	c.t = c.t.Add(48 * time.Hour)
	n, err := s.Sweep()
	if err != nil || n == 0 {
		t.Fatalf("sweep freed %d (%v)", n, err)
	}
	if got := s.FreedSegments(); got != int64(n) {
		t.Fatalf("FreedSegments = %d, want %d", got, n)
	}
	if n2, _ := s.Sweep(); n2 != 0 || s.FreedSegments() != int64(n) {
		t.Fatalf("a second sweep frees %d; the total must stay at %d", n2, n)
	}
}
