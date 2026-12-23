package queuestore

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/queueentry"
)

// ADR-070 §2 and ADR-084 S3: a fork is the producer's fault, and the replica keeps
// the conflicting signed entry as a durable rejection record, so the proof survives
// a restart. The record is a length-prefixed sequence of frames in a file of the
// chain's directory. The name has no .log suffix, so load never reads it as a
// segment.
const forkRecordName = "rejections.bin"

// MaxForkRecordsPerQueue bounds the rejection records one queue keeps, across all
// its producers. One conflict per producer and sequence is already a complete
// proof, so a producer that keeps forking cannot fill the disk with fsyncs (QG-style
// bound requested in review of #941). Conflicts past the bound are refused but not
// written; they are counted in ForkSuppressed.
const MaxForkRecordsPerQueue = 64

func (s *Store) forkRecordPath(qh string, producer [32]byte) string {
	return filepath.Join(s.chainDir(qh, producer), forkRecordName)
}

// recordFork appends one rejected entry to the chain's rejection record and fsyncs
// it before returning. The caller holds the store lock and refuses the entry with
// ErrFork either way.
func (s *Store) recordFork(e queueentry.Entry, signature, ciphertext []byte) error {
	qh, _ := chainKey(e.QueueID, e.ProducerKey)
	// Keep the first conflict per sequence: it already proves the fork.
	have, err := s.rejectionsOf(qh, e.ProducerKey)
	if err != nil {
		return err
	}
	for _, r := range have {
		if r.Entry.Sequence == e.Sequence {
			s.forkSuppressed++
			return nil
		}
	}
	total, err := s.queueRejectionCount(qh)
	if err != nil {
		return err
	}
	if total >= MaxForkRecordsPerQueue {
		s.forkSuppressed++
		return nil
	}
	dir := s.chainDir(qh, e.ProducerKey)
	if err := mkdirDurable(dir); err != nil {
		return err
	}
	path := s.forkRecordPath(qh, e.ProducerKey)
	_, statErr := fsys.Stat(path)
	created := errors.Is(statErr, fs.ErrNotExist)
	if statErr != nil && !created {
		return statErr
	}
	f, err := fsys.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	frame := encodeFrame(e, signature, ciphertext, s.cfg.Now().Unix())
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	rec = append(rec, frame...)
	if _, err := f.WriteAt(rec, info.Size()); err != nil {
		_ = f.Truncate(info.Size())
		return fmt.Errorf("write fork record: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(info.Size())
		return fmt.Errorf("fsync fork record: %w", err)
	}
	if created {
		if err := syncDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// Rejections returns the conflicting entries recorded for a chain, oldest first.
// It reads the file each time, so a restart sees the same records.
func (s *Store) Rejections(queueID []byte, producer [32]byte) ([]Stored, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, _ := chainKey(queueID, producer)
	return s.rejectionsOf(qh, producer)
}

// ForkSuppressed counts conflicts refused without a record: a second conflict at a
// sequence that already has one, or any conflict past MaxForkRecordsPerQueue.
func (s *Store) ForkSuppressed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forkSuppressed
}

// queueRejectionCount counts the records of every producer of one queue.
func (s *Store) queueRejectionCount(qh string) (int, error) {
	dirs, err := fsys.ReadDir(filepath.Join(s.cfg.Dir, "queue", qh))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	total := 0
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		raw, err := hexDecode32(d.Name())
		if err != nil {
			continue
		}
		recs, err := s.rejectionsOf(qh, raw)
		if err != nil {
			return 0, err
		}
		total += len(recs)
	}
	return total, nil
}

// rejectionsOf reads one chain's record file; the caller holds the lock.
func (s *Store) rejectionsOf(qh string, producer [32]byte) ([]Stored, error) {
	raw, err := fsys.ReadFile(s.forkRecordPath(qh, producer))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Stored
	for len(raw) > 0 {
		if len(raw) < 4 {
			return nil, errors.New("fork record: truncated length")
		}
		n := int(binary.BigEndian.Uint32(raw[:4]))
		if n <= 0 || len(raw) < 4+n {
			return nil, errors.New("fork record: truncated frame")
		}
		rec, err := decodeFrame(raw[4 : 4+n])
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
		raw = raw[4+n:]
	}
	return out, nil
}

func hexDecode32(name string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(name)
	if err != nil || len(b) != 32 {
		return out, errors.New("not a producer directory")
	}
	copy(out[:], b)
	return out, nil
}
