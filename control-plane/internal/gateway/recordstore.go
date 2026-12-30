package gateway

// The highest signed_at the gateway has accepted for each lease, kept on disk
// (ADR-069 Amendment 3, reader rule 1). The kept value records the key that signed
// it, the finalized block at which that key was read, and the SHA-256 of the signed
// bytes. Rules:
//
//   - A record with a signed_at below the kept one is refused.
//   - An equal signed_at is accepted only for the same bytes (the Agent sends the same
//     record again, and a restarted gateway holds nothing); other bytes are refused.
//   - A record under the same key as the kept one: a higher signed_at replaces it.
//   - A record under another key replaces the kept value only when the key was read at
//     a higher finalized block than the kept key. A lower or equal block is refused, so
//     a record signed by an older key cannot reset the value.
//
// The file is rewritten whole, through a temporary file, a sync and a rename, so a
// crash leaves the old or the new file, never a part. A file that does not read back
// (or holds values out of range) is an error, and the gateway opens nothing for the
// leases it covers.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// ErrStaleRecord is returned for a record the rules above refuse.
var ErrStaleRecord = errors.New("record is older than the kept one")

type keptRecord struct {
	// Generation is the rotation counter of the key that signed the record. A file written before it has 0.
	Generation uint64 `json:"generation"`
	SignedAt   uint64 `json:"signed_at"`
	KeyHex     string `json:"key_hex"`
	KeyBlock   uint64 `json:"key_block"`
	DigestHex  string `json:"digest_hex"`
}

// RecordStore is the per-lease highest signed_at, on disk.
type RecordStore struct {
	mu   sync.Mutex
	path string
	kept map[uint64]keptRecord
}

// OpenRecordStore loads the file at path. A missing file is an empty store, and it is
// logged: a deleted file loses the protection. A file that does not parse, or holds a
// null or an out-of-range value, is an error.
func OpenRecordStore(path string) (*RecordStore, error) {
	s := &RecordStore{path: path, kept: map[uint64]keptRecord{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("gateway: record store %s does not exist yet; starting empty", path)
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var entries map[string]*keptRecord
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return nil, fmt.Errorf("record store %s does not read back", path)
	}
	for name, v := range entries {
		lease, err := strconv.ParseUint(name, 10, 64)
		if err != nil || v == nil {
			return nil, fmt.Errorf("record store %s: bad entry %q", path, name)
		}
		key, err := hex.DecodeString(v.KeyHex)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("record store %s: bad key for lease %d", path, lease)
		}
		digest, err := hex.DecodeString(v.DigestHex)
		if err != nil || len(digest) != 32 {
			return nil, fmt.Errorf("record store %s: bad digest for lease %d", path, lease)
		}
		s.kept[lease] = *v
	}
	return s, nil
}

// Accept applies the rules above to a record for lease: its signed_at, the key that
// signed it, the finalized block at which that key was read, and the SHA-256 of the
// signed bytes. It persists before it returns when the kept value changes.
func (s *RecordStore) Accept(lease, generation, signedAt uint64, key []byte, keyBlock uint64, digest [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, had := s.kept[lease]
	next := keptRecord{Generation: generation, SignedAt: signedAt, KeyHex: hex.EncodeToString(key), KeyBlock: keyBlock, DigestHex: hex.EncodeToString(digest[:])}
	switch {
	case !had:
	case generation < cur.Generation:
		// The newest is the greatest by (counter, signed_at). A record from an older counter loses whatever
		// its signed_at says.
		return ErrStaleRecord
	case generation > cur.Generation:
		if keyBlock <= cur.KeyBlock {
			return ErrStaleRecord // a key read at an older or equal block cannot reset the value
		}
	case cur.KeyHex == next.KeyHex:
		switch {
		case signedAt < cur.SignedAt:
			return ErrStaleRecord
		case signedAt == cur.SignedAt:
			if cur.DigestHex == next.DigestHex {
				return nil // the same record again: nothing changes
			}
			return ErrStaleRecord
		}
	default:
		return ErrStaleRecord // one counter is one key in force
	}
	if had && cur.KeyHex == next.KeyHex && next.KeyBlock < cur.KeyBlock {
		// RS5: the same key never gives back the block it was read at.
		next.KeyBlock = cur.KeyBlock
	}
	s.kept[lease] = next
	if err := s.persist(); err != nil {
		if had {
			s.kept[lease] = cur
		} else {
			delete(s.kept, lease)
		}
		return err
	}
	return nil
}

// Kept returns the kept signed_at, key and key block for lease, if any.
func (s *RecordStore) Kept(lease uint64) (signedAt uint64, key []byte, keyBlock uint64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.kept[lease]
	if !ok {
		return 0, nil, 0, false
	}
	key, _ = hex.DecodeString(cur.KeyHex)
	return cur.SignedAt, key, cur.KeyBlock, true
}

// Forget drops a lease's kept value, when the lease ends.
func (s *RecordStore) Forget(lease uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.kept[lease]
	if !ok {
		return nil
	}
	delete(s.kept, lease)
	if err := s.persist(); err != nil {
		s.kept[lease] = prev
		return err
	}
	return nil
}

func (s *RecordStore) persist() error {
	out := make(map[string]keptRecord, len(s.kept))
	for lease, v := range s.kept {
		out[strconv.FormatUint(lease, 10)] = v
	}
	raw, err := json.Marshal(out)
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
