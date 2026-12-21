package queuestore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
)

// ADR-071 §3: a consumer receives a message under a lease that expires at a
// block height. Leases are records in leases.log beside the queue's chains,
// so a restart does not reset them. A lease is visible again at its deadline
// block, not before.

// ErrNoBlockSource is returned when a lease call runs without Config.BlockHeight.
var ErrNoBlockSource = errors.New("lease calls need Config.BlockHeight")

const (
	leaseKindLeased byte = 1
	leaseKindAcked  byte = 2
)

type leaseKey struct {
	queue    string
	producer [32]byte
	consumer [32]byte
	seq      uint64
}

type leaseState struct {
	deadline uint64 // block height at which the lease expires
	receives uint32
	acked    bool
}

func (s *Store) leasePath(qh string) string {
	return filepath.Join(s.cfg.Dir, "queue", qh, "leases.log")
}

// leaseFile opens (or returns) the lease log for a queue. The caller holds s.mu.
func (s *Store) leaseFile(qh string) (*os.File, error) {
	if f := s.lfiles[qh]; f != nil {
		return f, nil
	}
	qdir := filepath.Join(s.cfg.Dir, "queue", qh)
	if err := mkdirDurable(qdir); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(s.leasePath(qh))
	created := os.IsNotExist(statErr)
	f, err := os.OpenFile(s.leasePath(qh), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if created {
		if err := syncDir(qdir); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	s.lfiles[qh] = f
	return f, nil
}

// loadLeases replays every queue's lease log. A torn tail is truncated; any
// other damage is ErrCorrupt.
func (s *Store) loadLeases() error {
	root := filepath.Join(s.cfg.Dir, "queue")
	qdirs, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, qd := range qdirs {
		path := filepath.Join(root, qd.Name(), "leases.log")
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var off int
		for off < len(data) {
			key, st, n, err := parseLease(data[off:], qd.Name())
			if err != nil {
				f, oerr := os.OpenFile(path, os.O_RDWR, 0o600)
				if oerr != nil {
					return oerr
				}
				if terr := f.Truncate(int64(off)); terr != nil {
					_ = f.Close()
					return terr
				}
				_ = f.Close()
				break
			}
			s.applyLease(key, st)
			off += n
		}
	}
	return nil
}

func (s *Store) applyLease(key leaseKey, st leaseState) {
	cur := s.leases[key]
	if cur == nil {
		cur = &leaseState{}
		s.leases[key] = cur
	}
	if st.acked {
		cur.acked = true
		return
	}
	cur.deadline = st.deadline
	cur.receives = st.receives
}

// leaseFrame: be_u32(len body) ++ body ++ be_u32(crc32c body).
// body: kind(1) ++ producer(32) ++ consumer(32) ++ seq(8) ++ deadline(8) ++ receives(4).
func encodeLease(kind byte, key leaseKey, st leaseState) []byte {
	body := []byte{kind}
	body = append(body, key.producer[:]...)
	body = append(body, key.consumer[:]...)
	body = binary.BigEndian.AppendUint64(body, key.seq)
	body = binary.BigEndian.AppendUint64(body, st.deadline)
	body = binary.BigEndian.AppendUint32(body, st.receives)
	out := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	out = append(out, body...)
	return binary.BigEndian.AppendUint32(out, crc32.Checksum(body, crcTable))
}

const leaseBodyLen = 1 + 32 + 32 + 8 + 8 + 4

func parseLease(b []byte, qh string) (leaseKey, leaseState, int, error) {
	if len(b) < 4 {
		return leaseKey{}, leaseState{}, 0, io.ErrUnexpectedEOF
	}
	if int(binary.BigEndian.Uint32(b)) != leaseBodyLen || len(b) < 4+leaseBodyLen+4 {
		return leaseKey{}, leaseState{}, 0, errors.New("bad lease frame")
	}
	body := b[4 : 4+leaseBodyLen]
	if crc32.Checksum(body, crcTable) != binary.BigEndian.Uint32(b[4+leaseBodyLen:]) {
		return leaseKey{}, leaseState{}, 0, errors.New("lease crc mismatch")
	}
	var key leaseKey
	key.queue = qh
	kind := body[0]
	copy(key.producer[:], body[1:33])
	copy(key.consumer[:], body[33:65])
	key.seq = binary.BigEndian.Uint64(body[65:73])
	st := leaseState{
		deadline: binary.BigEndian.Uint64(body[73:81]),
		receives: binary.BigEndian.Uint32(body[81:85]),
		acked:    kind == leaseKindAcked,
	}
	if kind != leaseKindLeased && kind != leaseKindAcked {
		return leaseKey{}, leaseState{}, 0, fmt.Errorf("unknown lease kind %d", kind)
	}
	return key, st, 4 + leaseBodyLen + 4, nil
}

// writeLease appends one fsynced lease record and applies it.
func (s *Store) writeLease(key leaseKey, kind byte, st leaseState) error {
	f, err := s.leaseFile(key.queue)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	frame := encodeLease(kind, key, st)
	if _, err := f.WriteAt(frame, info.Size()); err != nil {
		_ = f.Truncate(info.Size())
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(info.Size())
		return err
	}
	s.applyLease(key, st)
	return nil
}

// Receive leases the lowest sequence of a producer's chain that this consumer
// has not acked and that is not under a live lease. The lease runs for
// visibilityBlocks finalized blocks. A message received maxReceives times is
// skipped; the dead-letter queue (ADR-060 §7) is not built yet.
func (s *Store) Receive(queueID []byte, producer, consumer [32]byte, visibilityBlocks uint64, maxReceives uint32) (Stored, error) {
	if s.cfg.BlockHeight == nil {
		return Stored{}, ErrNoBlockSource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil || c.tipSeq == 0 {
		return Stored{}, ErrNotFound
	}
	now := s.cfg.BlockHeight()
	for seq := c.firstSeq; seq <= c.tipSeq; seq++ {
		lk := leaseKey{queue: qh, producer: producer, consumer: consumer, seq: seq}
		st := s.leases[lk]
		if st != nil && st.acked {
			continue
		}
		if st != nil && now < st.deadline {
			continue // still leased
		}
		if st != nil && st.receives >= maxReceives {
			continue // dead-letter pending (ADR-060 Q4)
		}
		next := leaseState{deadline: now + visibilityBlocks, receives: 1}
		if st != nil {
			next.receives = st.receives + 1
		}
		rec, err := s.readLoc(c.locs[seq-c.firstSeq])
		if err != nil {
			return Stored{}, err
		}
		if err := s.writeLease(lk, leaseKindLeased, next); err != nil {
			return Stored{}, err
		}
		return rec, nil
	}
	return Stored{}, ErrNotFound
}

// Ack records that a consumer has processed a sequence. It is final.
func (s *Store) Ack(queueID []byte, producer, consumer [32]byte, sequence uint64) error {
	if s.cfg.BlockHeight == nil {
		return ErrNoBlockSource
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil || sequence < c.firstSeq || sequence > c.tipSeq {
		return ErrNotFound
	}
	lk := leaseKey{queue: qh, producer: producer, consumer: consumer, seq: sequence}
	st := s.leases[lk]
	if st == nil {
		return errors.New("ack without a lease")
	}
	if st.acked {
		return nil
	}
	return s.writeLease(lk, leaseKindAcked, *st)
}
