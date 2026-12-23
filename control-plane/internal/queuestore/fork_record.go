package queuestore

import (
	"encoding/binary"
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

func (s *Store) forkRecordPath(qh string, producer [32]byte) string {
	return filepath.Join(s.chainDir(qh, producer), forkRecordName)
}

// recordFork appends one rejected entry to the chain's rejection record and fsyncs
// it before returning. The caller holds the store lock and refuses the entry with
// ErrFork either way.
func (s *Store) recordFork(e queueentry.Entry, signature, ciphertext []byte) error {
	qh, _ := chainKey(e.QueueID, e.ProducerKey)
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
