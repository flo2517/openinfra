package queuestore

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/openinfra/network/internal/queueentry"
)

// The caught-up rule (ADR-084 amendment 1, QG31 to QG36). A replica is caught up only if
//
//  1. the node key exists and was created by the same one-time init that made the empty
//     tip file and the marker (queuenode.InitReplica);
//  2. the state directory (tips and key) is separate from the store directory;
//  3. the tip file parses after cutting only a torn tail; damage before it is lost;
//  4. every chain that holds entries has a tip record, and no record is ahead of its
//     chain or names another entry at its sequence;
//  5. the marker exists.
//
// Any other state removes the marker at open, and the node signs nothing until a
// repair (not built). A rolled-back tip file is not lost: the store still holds the
// newer entries and refuses any fork at their sequences.

// tipsName is the tip file, kept in the state directory beside the node key. Each
// record is a chain's highest durable sequence with its entry hash, written before an
// append returns.
const tipsName = "tips.bin"

// tipRec is one chain's durable tip.
type tipRec struct {
	queueID  []byte
	producer [32]byte
	seq      uint64
	first    uint64 // the first retained sequence, written before a file is removed (QG40)
	hash     [32]byte
}

// stateDir is the directory of the tip file and the node key. It is never the store
// directory when a signer is configured (node.New checks it).
func (s *Store) stateDir() string {
	if s.cfg.StateDir != "" {
		return s.cfg.StateDir
	}
	return s.cfg.Dir
}

// Dirs returns the store directory and the state directory.
func (s *Store) Dirs() (dir, state string) { return s.cfg.Dir, s.stateDir() }

func (s *Store) tipsPath() string { return filepath.Join(s.stateDir(), tipsName) }

func tipLen(queueIDLen int) int { return 2 + queueIDLen + 32 + 8 + 8 + 32 + 4 }

// maxTipLen is the largest record (a queue id of 64 bytes). A torn write leaves less
// than this at the end of the file, so a longer cut part is damage (QG38).
var maxTipLen = tipLen(64)

func encodeTip(r tipRec) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(r.queueID)))
	b = append(b, r.queueID...)
	b = append(b, r.producer[:]...)
	b = binary.BigEndian.AppendUint64(b, r.seq)
	b = binary.BigEndian.AppendUint64(b, r.first)
	b = append(b, r.hash[:]...)
	return binary.BigEndian.AppendUint32(b, crc32Of(b))
}

// parseTips reads the tip file. It returns the records by chain, the length of the
// good prefix, the number of repeated chains, and whether the file is damaged before
// its tail. A last record that is incomplete, or fails its checksum and ends the
// file, is a torn tail: its append never returned success, so it is cut.
func parseTips(raw []byte) (recs map[string]tipRec, good, repeats int, damaged bool) {
	recs = map[string]tipRec{}
	off := 0
	for off < len(raw) {
		if off+2 > len(raw) {
			return recs, off, repeats, false
		}
		n := int(binary.BigEndian.Uint16(raw[off:]))
		end := off + tipLen(n)
		if end > len(raw) {
			// A torn write is shorter than one record. A longer cut part means a
			// damaged length in the middle, and the good records after it must not
			// be cut (QG38).
			return recs, off, repeats, len(raw)-off > maxTipLen
		}
		if crc32Of(raw[off:end-4]) != binary.BigEndian.Uint32(raw[end-4:end]) {
			if end == len(raw) {
				return recs, off, repeats, false
			}
			return recs, off, repeats, true
		}
		var r tipRec
		r.queueID = append([]byte(nil), raw[off+2:off+2+n]...)
		p := off + 2 + n
		copy(r.producer[:], raw[p:p+32])
		r.seq = binary.BigEndian.Uint64(raw[p+32:])
		r.first = binary.BigEndian.Uint64(raw[p+40:])
		copy(r.hash[:], raw[p+48:p+80])
		_, key := chainKey(r.queueID, r.producer)
		if _, dup := recs[key]; dup {
			repeats++
		}
		recs[key] = r
		off = end
	}
	return recs, off, repeats, false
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

// rewriteTips replaces the tip file with one record per chain, atomically: a temporary
// file is written and fsynced, then renamed over the old file (QG36).
func (s *Store) rewriteTips(recs map[string]tipRec) error {
	var out []byte
	for _, r := range recs {
		out = append(out, encodeTip(r)...)
	}
	tmp := s.tipsPath() + ".tmp"
	f, err := fsys.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(out, 0); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := fsys.Rename(tmp, s.tipsPath()); err != nil {
		return err
	}
	return syncDir(s.stateDir())
}

// writeChainTip durably appends the chain's record and makes it the chain's tip. The
// caller holds the store lock.
func (s *Store) writeChainTip(queueID []byte, producer [32]byte, seq uint64, hash [32]byte, first uint64) error {
	_, key := chainKey(queueID, producer)
	r := tipRec{queueID: append([]byte(nil), queueID...), producer: producer, seq: seq, first: first, hash: hash}
	if err := s.writeTip(r); err != nil {
		return err
	}
	s.tips[key] = r
	return nil
}

// ensureTip makes the chain's durable tip at least seq, writing a record if it is not
// already there. A chain with no record starts at first sequence 1. The caller holds
// the store lock.
func (s *Store) ensureTip(queueID []byte, producer [32]byte, seq uint64, hash [32]byte) error {
	_, key := chainKey(queueID, producer)
	cur, ok := s.tips[key]
	if ok && cur.seq >= seq {
		return nil
	}
	first := uint64(1)
	if ok {
		first = cur.first
	}
	return s.writeChainTip(queueID, producer, seq, hash, first)
}

// checkTips applies the rule at open (QG33 to QG36). It cuts a torn tail before anything
// is appended, compacts repeated records, and removes the marker on any failure.
func (s *Store) checkTips() error {
	_, statErr := fsys.Stat(s.caughtUpPath())
	markerExists := statErr == nil
	raw, err := fsys.ReadFile(s.tipsPath())
	if errors.Is(err, fs.ErrNotExist) {
		// QG34: no tip file. Chains, or a marker, without one cannot be caught up.
		if len(s.chains) > 0 || markerExists {
			return s.markLost()
		}
		return nil
	}
	if err != nil {
		return err
	}
	recs, good, repeats, damaged := parseTips(raw)
	if damaged {
		return s.markLost()
	}
	// QG48: every check is judged on the parsed records before the file is cut or
	// rewritten. Otherwise a stop between the cut and the judgement leaves no evidence,
	// and the next open says caught up with an entry missing.
	for key, c := range s.chains {
		if c.tipSeq > 0 {
			if _, ok := recs[key]; !ok {
				return s.markLost() // rule 4: entries without a tip record
			}
		}
	}
	ahead := 0  // chains whose store is ahead of their tip record
	ahead1 := 0 // chains ahead by exactly one entry
	for key, r := range recs {
		c := s.chains[key]
		if c == nil {
			if r.seq == 0 {
				continue // QG39: the first record of a chain whose segment was never written
			}
			// an emptied chain (every entry swept, its last segment freed) keeps its tip record and no
			// file. It goes back in memory with its tip, so the node still confirms for its other queues.
			if r.first == r.seq+1 {
				qh, _ := chainKey(r.queueID, r.producer)
				s.chains[key] = &chain{firstSeq: r.first, tipSeq: r.seq, tipHash: r.hash,
					queueHex: qh, producerHex: hex.EncodeToString(r.producer[:])}
				continue
			}
			return s.markLost()
		}
		// An emptied chain whose next segment file is empty or torn: the store holds no record of it, but the
		// tip record says it was emptied (first = seq + 1). It goes back to its tip, and the file is kept.
		if c.tipSeq == 0 && c.firstSeq <= 1 && r.first == r.seq+1 && r.seq > 0 {
			c.firstSeq, c.tipSeq, c.tipHash = r.first, r.seq, r.hash
		}
		if c.tipSeq < r.seq {
			return s.markLost() // the chain is shorter than its tip
		}
		if c.tipSeq > 0 && c.firstSeq > r.first {
			return s.markLost() // QG40: segments are missing below the recorded first sequence
		}
		if c.tipSeq > r.seq {
			ahead++
			if c.tipSeq == r.seq+1 {
				ahead1++
			}
		}
		if r.seq == 0 || r.seq < c.firstSeq {
			continue // expired by retention, not lost
		}
		old, err := s.readLoc(c.locs[r.seq-c.firstSeq])
		if err != nil {
			return s.markLost()
		}
		h, err := queueentry.EntryHash(old.Entry)
		if err != nil || h != r.hash {
			return s.markLost() // another entry at the recorded sequence
		}
	}
	// QG38, QG49: a cut part of a whole record (tipLen(1) bytes or more) is caught up only
	// when the store is ahead of exactly that one chain, by exactly one entry. A shorter
	// part cannot hold a whole record, so it is cut and the vote stays: the sequence-0
	// record and Sweep's record can each be torn with nothing confirmed lost.
	if cut := len(raw) - good; cut >= tipLen(1) && (ahead != 1 || ahead1 != 1) {
		return s.markLost()
	}
	// The judgement passed, so the cut and the rewrite can go ahead.
	if good < len(raw) {
		if err := s.cutTipsTo(good); err != nil {
			return err
		}
	}
	s.tips = recs
	if repeats > 0 || good < len(raw) {
		if err := s.rewriteTips(recs); err != nil {
			return err
		}
	}
	// QG42: the store is ahead of a tip that went back, so the tip is raised to the
	// store's tip now. A later loss of the store's tail is then seen at the next open.
	for key, r := range recs {
		c := s.chains[key]
		if c != nil && c.tipSeq > r.seq {
			if err := s.writeChainTip(r.queueID, r.producer, c.tipSeq, c.tipHash, r.first); err != nil {
				return err
			}
		}
	}
	return nil
}

// cutTipsTo truncates the tip file to its good prefix, durably.
func (s *Store) cutTipsTo(n int) error {
	f, err := fsys.OpenFile(s.tipsPath(), os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(n)); err != nil {
		return err
	}
	return f.Sync()
}

// markLost removes the marker: the replica cannot sign until a repair writes it back.
func (s *Store) markLost() error {
	s.lost = true
	if err := fsys.Remove(s.caughtUpPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(s.cfg.Dir)
}

// crc32Of is the checksum of a tip record body.
func crc32Of(b []byte) uint32 { return crc32.Checksum(b, crcTable) }
