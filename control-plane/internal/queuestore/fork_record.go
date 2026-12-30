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

// ForkProof is the durable proof of a fork (QG23): the entry the chain holds at the
// sequence, and the conflicting entry a producer sent for it. Both are signed by the
// same producer key, so the proof stands on its own, without the chain.
type ForkProof struct {
	Original Stored
	Conflict Stored
}

// recordFork appends one fork proof to the chain's rejection record and fsyncs it
// before returning. The caller holds the store lock and refuses the entry with
// ErrFork either way. The proof keeps the core and the signature of each entry, not
// the ciphertext: each signature covers ciphertext_hash, which is all the proof
// needs (QG21).
func (s *Store) recordFork(original Stored, e queueentry.Entry, signature []byte) error {
	qh, _ := chainKey(e.QueueID, e.ProducerKey)
	// Keep the first conflict per sequence: it already proves the fork.
	have, _, err := s.rejectionsOf(qh, e.ProducerKey)
	if err != nil {
		return err
	}
	for _, r := range have {
		if r.Conflict.Entry.Sequence == e.Sequence {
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
	// QG20: a torn tail from an earlier crash is cut before the new frame goes after
	// the last good one, so the proofs before it stay readable.
	if raw, rerr := fsys.ReadFile(path); rerr == nil {
		_, good, _ := parseForkRecords(raw)
		if good < len(raw) {
			if err := f.Truncate(int64(good)); err != nil {
				return fmt.Errorf("cut torn fork record tail: %w", err)
			}
			info, err = f.Stat()
			if err != nil {
				return err
			}
		}
	}
	now := s.cfg.Now().Unix()
	body := append(encodeFrame(original.Entry, original.Signature, nil, now), encodeFrame(e, signature, nil, now)...)
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	rec = append(rec, body...)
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
func (s *Store) Rejections(queueID []byte, producer [32]byte) ([]ForkProof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, _ := chainKey(queueID, producer)
	recs, _, err := s.rejectionsOf(qh, producer)
	return recs, err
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
		recs, _, err := s.rejectionsOf(qh, raw)
		if err != nil {
			return 0, err
		}
		total += len(recs)
	}
	return total, nil
}

// rejectionsOf reads one chain's record file; the caller holds the lock. A torn
// tail (a crash mid-write) is not an error: the frames before it are returned.
func (s *Store) rejectionsOf(qh string, producer [32]byte) ([]ForkProof, int, error) {
	raw, err := fsys.ReadFile(s.forkRecordPath(qh, producer))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	recs, _, _ := parseForkRecords(raw)
	return recs, len(raw), nil
}

// parseForkRecords returns the proofs up to the first one that is torn or fails its
// checksum, and the byte length of that good prefix.
func parseForkRecords(raw []byte) ([]ForkProof, int, error) {
	var out []ForkProof
	off := 0
	for off < len(raw) {
		if len(raw)-off < 4 {
			break
		}
		n := int(binary.BigEndian.Uint32(raw[off : off+4]))
		if n <= 0 || len(raw)-off-4 < n {
			break
		}
		body := raw[off+4 : off+4+n]
		orig, used, err := parseFrame(body)
		if err != nil {
			break
		}
		conf, used2, err := parseFrame(body[used:])
		if err != nil || used+used2 != n {
			break
		}
		out = append(out, ForkProof{Original: orig, Conflict: conf})
		off += 4 + n
	}
	return out, off, nil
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

// sweepForkRecords removes a chain's rejection record once every entry in it is
// past retention (QG21: ADR-060 §10). It returns the number of files removed.
func (s *Store) sweepForkRecords(cutoff int64) int {
	paths, err := filepath.Glob(filepath.Join(s.cfg.Dir, "queue", "*", "*", forkRecordName))
	if err != nil {
		return 0
	}
	removed := 0
	for _, path := range paths {
		raw, err := fsys.ReadFile(path)
		if err != nil {
			continue
		}
		recs, _, _ := parseForkRecords(raw)
		expired := true
		for _, r := range recs {
			if r.Conflict.RecordedAt.Unix() >= cutoff || r.Original.RecordedAt.Unix() >= cutoff {
				expired = false
				break
			}
		}
		if !expired {
			continue
		}
		if err := fsys.Remove(path); err == nil {
			removed++
		}
	}
	return removed
}
