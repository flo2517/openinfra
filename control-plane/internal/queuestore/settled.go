package queuestore

import (
	"encoding/binary"
	"errors"
	"sort"

	"github.com/openinfra/network/internal/queueentry"
)

// settledDomain separates a settled-state signature from every other message a replica signs.
const settledDomain = "openinfra-queue-settled-v1\x00"

// Consumer states in a settled-state answer.
const (
	SettledOpen byte = iota
	SettledAcked
	SettledDead
)

// SettledLine is one sequence of a settled-state answer. Held is false when this replica does not hold the
// sequence (removed by retention or never stored); then Hash and States are unused.
type SettledLine struct {
	Sequence uint64
	Held     bool
	Hash     [32]byte
	States   []byte // one per consumer, in the order of the answer's consumers
}

// SortConsumers returns the consumers in account-byte order: the one order every answer uses.
func SortConsumers(consumers [][32]byte) [][32]byte {
	out := append([][32]byte(nil), consumers...)
	sort.Slice(out, func(i, j int) bool {
		for k := range out[i] {
			if out[i][k] != out[j][k] {
				return out[i][k] < out[j][k]
			}
		}
		return false
	})
	return out
}

// SettledMessage is the byte string a replica signs for a settled-state answer. It names the provider, the
// queue, the producer, the asker's challenge, the finalized height, the first sequence still kept (first),
// the consumers in order, and every line.
func SettledMessage(genesis, provider [32]byte, queueID []byte, producer, challenge [32]byte, height, first uint64,
	consumers [][32]byte, lines []SettledLine) []byte {
	msg := make([]byte, 0, 256+len(queueID)+len(lines)*(8+1+32+len(consumers)))
	msg = append(msg, settledDomain...)
	msg = append(msg, genesis[:]...)
	msg = append(msg, provider[:]...)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(queueID)))
	msg = append(msg, queueID...)
	msg = append(msg, producer[:]...)
	msg = append(msg, challenge[:]...)
	msg = binary.BigEndian.AppendUint64(msg, height)
	msg = binary.BigEndian.AppendUint64(msg, first)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(consumers)))
	for _, c := range consumers {
		msg = append(msg, c[:]...)
	}
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(lines)))
	for _, l := range lines {
		msg = binary.BigEndian.AppendUint64(msg, l.Sequence)
		if l.Held {
			msg = append(msg, 1)
		} else {
			msg = append(msg, 0)
		}
		msg = append(msg, l.Hash[:]...)
		msg = append(msg, l.States...)
	}
	return msg
}

// SettledView reads up to count sequences from from for the given consumers, which must be in the order of
// SortConsumers. first is the first sequence this chain still keeps (0 when the chain is empty here).
func (s *Store) SettledView(queueID []byte, producer [32]byte, from uint64, count int, consumers [][32]byte) (first uint64, lines []SettledLine, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	qh, key := chainKey(queueID, producer)
	c := s.chains[key]
	if c == nil {
		return 0, nil, nil
	}
	first = c.firstSeq
	for i := 0; i < count; i++ {
		seq := from + uint64(i)
		line := SettledLine{Sequence: seq, States: make([]byte, len(consumers))}
		if seq >= c.firstSeq && seq <= c.tipSeq {
			st, rerr := s.readLoc(c.locs[seq-c.firstSeq])
			if rerr != nil {
				return first, nil, rerr
			}
			h, herr := queueentry.EntryHash(st.Entry)
			if herr != nil {
				return first, nil, herr
			}
			line.Held = true
			line.Hash = h
			for j, con := range consumers {
				if ls := s.leases[leaseKey{queue: qh, producer: producer, consumer: con, seq: seq}]; ls != nil {
					switch {
					case ls.acked:
						line.States[j] = SettledAcked
					case ls.dead:
						line.States[j] = SettledDead
					}
				}
			}
		}
		lines = append(lines, line)
	}
	if first == 0 {
		return 0, nil, errors.New("settled view: chain has no first sequence")
	}
	return first, lines, nil
}
