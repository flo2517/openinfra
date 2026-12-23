package gateway

// The highest signed_at the gateway has accepted for each lease, kept on disk
// (ADR-069 Amendment 3, reader rule 1). A record with a signed_at not above the kept
// one is refused, also after a restart. The kept value belongs to the key that signed
// it: when the provider's present key changes, the kept value starts again.
//
// The file is rewritten whole, through a temporary file and a rename, so a crash
// leaves the old or the new file, never a part. A file that does not read back is an
// error: the gateway then opens nothing for the leases it covers (fail closed).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ErrStaleRecord is returned for a record not above the kept signed_at.
var ErrStaleRecord = errors.New("record is not newer than the kept one")

type keptRecord struct {
	SignedAt uint64 `json:"signed_at"`
	KeyHex   string `json:"key_hex"`
}

// RecordStore is the per-lease highest signed_at, on disk.
type RecordStore struct {
	mu   sync.Mutex
	path string
	kept map[uint64]keptRecord
}

// OpenRecordStore loads the file at path. A missing file is an empty store; a file
// that does not parse is an error.
func OpenRecordStore(path string) (*RecordStore, error) {
	s := &RecordStore{path: path, kept: map[uint64]keptRecord{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.kept); err != nil {
		return nil, fmt.Errorf("record store %s does not read back: %w", path, err)
	}
	return s, nil
}

// Accept stores signedAt for lease, signed by key, if it is newer than the kept value
// for that key, or if the key is new for the lease. It persists before it returns.
// A stale record returns ErrStaleRecord and changes nothing.
func (s *RecordStore) Accept(lease, signedAt uint64, key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keyHex := hex.EncodeToString(key)
	if cur, ok := s.kept[lease]; ok && cur.KeyHex == keyHex && signedAt <= cur.SignedAt {
		return ErrStaleRecord
	}
	prev, had := s.kept[lease]
	s.kept[lease] = keptRecord{SignedAt: signedAt, KeyHex: keyHex}
	if err := s.persist(); err != nil {
		if had {
			s.kept[lease] = prev
		} else {
			delete(s.kept, lease)
		}
		return err
	}
	return nil
}

// Kept returns the kept signed_at and key for lease, if any.
func (s *RecordStore) Kept(lease uint64) (signedAt uint64, key []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.kept[lease]
	if !ok {
		return 0, nil, false
	}
	key, err := hex.DecodeString(cur.KeyHex)
	if err != nil {
		return 0, nil, false
	}
	return cur.SignedAt, key, true
}

// Forget drops a lease's kept value, when the lease ends.
func (s *RecordStore) Forget(lease uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.kept[lease]; !ok {
		return nil
	}
	prev := s.kept[lease]
	delete(s.kept, lease)
	if err := s.persist(); err != nil {
		s.kept[lease] = prev
		return err
	}
	return nil
}

func (s *RecordStore) persist() error {
	raw, err := json.Marshal(s.kept)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".recordstore-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(bytes.TrimSpace(raw)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
