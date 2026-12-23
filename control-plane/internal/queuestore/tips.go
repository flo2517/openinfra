package queuestore

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/queueentry"
)

// tipsName is the tip record file, kept in the state directory beside the node's
// key (QG31). Each record is the highest sequence a chain has stored durably, with
// its entry hash, and it is written before an append returns.
const tipsName = "tips.bin"

// tipRec is one chain's durable tip.
type tipRec struct {
	queueID  []byte
	producer [32]byte
	seq      uint64
	hash     [32]byte
}

func (s *Store) stateDir() string {
	if s.cfg.StateDir != "" {
		return s.cfg.StateDir
	}
	return s.cfg.Dir
}

func (s *Store) tipsPath() string { return filepath.Join(s.stateDir(), tipsName) }

func encodeTip(r tipRec) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(r.queueID)))
	b = append(b, r.queueID...)
	b = append(b, r.producer[:]...)
	b = binary.BigEndian.AppendUint64(b, r.seq)
	b = append(b, r.hash[:]...)
	return binary.BigEndian.AppendUint32(b, crc32Of(b))
}

// parseTips returns the records of the good prefix, keyed by chain, and its length.
// A torn or damaged record ends the prefix; it was never confirmed.
func parseTips(raw []byte) (map[string]tipRec, int) {
	out := map[string]tipRec{}
	off := 0
	for off+2 <= len(raw) {
		n := int(binary.BigEndian.Uint16(raw[off:]))
		end := off + 2 + n + 32 + 8 + 32 + 4
		if end > len(raw) {
			break
		}
		body := raw[off : end-4]
		if crc32Of(body) != binary.BigEndian.Uint32(raw[end-4:end]) {
			break
		}
		var r tipRec
		r.queueID = append([]byte(nil), raw[off+2:off+2+n]...)
		p := off + 2 + n
		copy(r.producer[:], raw[p:p+32])
		r.seq = binary.BigEndian.Uint64(raw[p+32:])
		copy(r.hash[:], raw[p+40:p+72])
		_, key := chainKey(r.queueID, r.producer)
		out[key] = r
		off = end
	}
	return out, off
}

// writeTip appends one record to the tip file and fsyncs it before it returns.
func (s *Store) writeTip(r tipRec) error {
	if err := mkdirDurable(s.stateDir()); err != nil {
		return err
	}
	path := s.tipsPath()
	_, statErr := fsys.Stat(path)
	created := errors.Is(statErr, fs.ErrNotExist)
	f, err := fsys.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	rec := encodeTip(r)
	if _, err := f.WriteAt(rec, info.Size()); err != nil {
		_ = f.Truncate(info.Size())
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(info.Size())
		return err
	}
	if created {
		return syncDir(s.stateDir())
	}
	return nil
}

// ensureTip makes the chain's durable tip at least seq, writing a record if it is
// not already there. The caller holds the store lock.
func (s *Store) ensureTip(queueID []byte, producer [32]byte, seq uint64, hash [32]byte) error {
	_, key := chainKey(queueID, producer)
	if cur, ok := s.tips[key]; ok && cur.seq >= seq {
		return nil
	}
	r := tipRec{queueID: append([]byte(nil), queueID...), producer: producer, seq: seq, hash: hash}
	if err := s.writeTip(r); err != nil {
		return err
	}
	s.tips[key] = r
	return nil
}

// checkTips runs at open (QG31). A chain below its recorded tip, a chain that is
// missing, or an entry whose hash differs from the recorded one means this directory
// is not what the replica confirmed: it loses caught-up and cannot vote until a
// repair, which is not built yet. Any restore of an older copy lands here too.
func (s *Store) checkTips() error {
	raw, err := fsys.ReadFile(s.tipsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	recs, _ := parseTips(raw)
	s.tips = recs
	for key, r := range recs {
		c := s.chains[key]
		if c == nil || c.tipSeq < r.seq {
			return s.markLost()
		}
		if r.seq < c.firstSeq {
			continue // expired by retention, not lost
		}
		old, err := s.readLoc(c.locs[r.seq-c.firstSeq])
		if err != nil {
			return s.markLost()
		}
		h, err := queueentry.EntryHash(old.Entry)
		if err != nil || h != r.hash {
			return s.markLost()
		}
	}
	return nil
}

func (s *Store) markLost() error {
	s.lost = true
	if err := fsys.Remove(s.caughtUpPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(s.cfg.Dir)
}

// crc32Of is the checksum of a tip record body.
func crc32Of(b []byte) uint32 { return crc32.Checksum(b, crcTable) }
