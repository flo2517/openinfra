package mailbox

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// highestRecord is the durable record of each lease's highest sequence and its
// consumer: one line per lease, "<lease id> <consumer, hex> <highest>\n". A raised
// sequence appends its line and syncs it before the PUT answers 200. A dropped lease
// rewrites the whole file. Only the highest sequence survives a restart: the
// entries do not. A tenant whose order is refused for a sequence at or below the
// recorded highest signs a new order above it.
type highestRecord struct {
	path      string
	file      *os.File
	broken    bool
	lastRetry time.Time
}

// highestRetrySpacing is the least time between two rewrites of a broken record.
const highestRetrySpacing = 5 * time.Second

// record appends a lease's new highest and syncs it. A nil record keeps nothing.
// A failed write marks the record broken: a line may be half written, so nothing
// more is appended until the store is opened again and the file is rewritten.
func (r *highestRecord) record(leaseID uint64, consumer [32]byte, sequence uint64) error {
	if r == nil {
		return nil
	}
	if r.broken {
		return errors.New("mailbox: the highest-sequence record is broken; restart to rewrite it")
	}
	line := fmt.Sprintf("%d %s %d\n", leaseID, hex.EncodeToString(consumer[:]), sequence)
	if _, err := r.file.WriteString(line); err != nil {
		r.broken = true
		return err
	}
	if err := r.file.Sync(); err != nil {
		r.broken = true
		return err
	}
	return nil
}

// retry rewrites a broken record from memory, at most once every highestRetrySpacing, so that a failed write
// heals without a restart. The rewrite's error is not lost: the append that follows refuses while the record is
// still broken, and that refusal is what the caller sees. The rewrite leaves the record broken if it fails.
func (r *highestRecord) retry(leases map[uint64]*snapshotOrderLease) {
	if r == nil || !r.broken || time.Since(r.lastRetry) < highestRetrySpacing {
		return
	}
	r.lastRetry = time.Now()
	_ = r.rewrite(leases)
}

// syncDirFor syncs the folder that holds the record. A variable so a test can fail it.
var syncDirFor = syncDir

// rewrite replaces the file with the records of leases, written to a temporary file
// that is synced and renamed over it, and reopens the append handle on the result.
// Once the rename has happened the old handle points at the replaced file, so every
// later error leaves the record broken: nothing is appended until the store is opened again.
func (r *highestRecord) rewrite(leases map[uint64]*snapshotOrderLease) error {
	if r == nil {
		return nil
	}
	ids := make([]uint64, 0, len(leases))
	for id := range leases {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	tmp := r.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, id := range ids {
		lease := leases[id]
		if _, err := fmt.Fprintf(w, "%d %s %d\n", id, hex.EncodeToString(lease.consumer[:]), lease.highest); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// The old handle points at the replaced file: close it and mark the record broken
	// before anything else can fail.
	if r.file != nil {
		_ = r.file.Close()
	}
	r.file, r.broken = nil, true
	if err := syncDirFor(filepath.Dir(r.path)); err != nil {
		return err
	}
	nf, err := os.OpenFile(r.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	r.file, r.broken = nf, false
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// NewDurableSnapshotOrderStore opens the store with each lease's highest sequence
// and consumer read from path, which is created when missing. A complete line that
// does not parse refuses the open. A last line without its newline was never synced,
// so it is dropped. The file is then rewritten clean before the store takes writes.
func NewDurableSnapshotOrderStore(maxLeases int, path string) (*SnapshotOrderStore, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	complete := []byte{}
	if n := bytes.LastIndexByte(raw, '\n'); n >= 0 {
		complete = raw[:n+1]
	}
	leases := make(map[uint64]*snapshotOrderLease)
	malformed := func(line int) error {
		return fmt.Errorf("mailbox: snapshot order record line %d is malformed; refusing to open", line)
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(complete), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, malformed(i + 1)
		}
		id, errID := strconv.ParseUint(fields[0], 10, 64)
		consumerBytes, errConsumer := hex.DecodeString(fields[1])
		sequence, errSeq := strconv.ParseUint(fields[2], 10, 64)
		if errID != nil || errConsumer != nil || errSeq != nil || len(consumerBytes) != 32 || sequence == 0 {
			return nil, malformed(i + 1)
		}
		var consumer [32]byte
		copy(consumer[:], consumerBytes)
		lease, ok := leases[id]
		if !ok {
			lease = &snapshotOrderLease{consumer: consumer, entries: make(map[uint64]snapshotOrderEntry)}
			leases[id] = lease
		} else if lease.consumer != consumer {
			return nil, malformed(i + 1)
		}
		if sequence > lease.highest {
			lease.highest = sequence
		}
	}
	r := &highestRecord{path: path}
	if err := r.rewrite(leases); err != nil {
		return nil, err
	}
	return &SnapshotOrderStore{leases: leases, maxLeases: maxLeases, highest: r}, nil
}

// Close releases the durable record's file. A store kept in memory has none.
func (s *SnapshotOrderStore) Close() error {
	if s.highest == nil || s.highest.file == nil {
		return nil
	}
	return s.highest.file.Close()
}

// EnableSnapshotOrdersDurable turns the route on, with each lease's highest sequence
// kept in highestPath, so a restart does not reopen a sequence that was used.
func (s *Server) EnableSnapshotOrdersDurable(maxLeases int, highestPath string) error {
	store, err := NewDurableSnapshotOrderStore(maxLeases, highestPath)
	if err != nil {
		return err
	}
	s.orders = store
	return nil
}
