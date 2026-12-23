package queuestore

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrNoQuorum is returned when fewer than W replicas confirmed a write durably.
// The write is not confirmed to the producer; it may still be repaired later.
var ErrNoQuorum = errors.New("queuestore: fewer than W replicas confirmed the entry durably")

// confirmDomain separates a replica's confirmation from every other signature.
const confirmDomain = "openinfra-queue-confirm-v1"

// Status bits a replica signs with its confirmation (QG22). A vote needs both.
const (
	// StatusDurable: the entry is fsynced to the replica's disk, not only in memory
	// (ADR-084 rule 6, test S6).
	StatusDurable byte = 0x01
	// StatusCaught: the replica is not recovering from a lost disk. A replica that
	// lost its disk does not vote until it has caught up (ADR-084 rule 7, test S7).
	StatusCaught byte = 0x02
	// StatusConfirmed is the only status that counts toward W.
	StatusConfirmed = StatusDurable | StatusCaught
)

// ReplicaReply is one replica's signed answer to an append.
type ReplicaReply struct {
	// Key is the replica's Ed25519 public key. It must be in the queue's replica set.
	Key [32]byte
	// EntryHash and Sequence name the entry the replica is confirming.
	EntryHash [32]byte
	Sequence  uint64
	// Status is what the replica signed: StatusDurable and StatusCaught bits.
	Status byte
	// Signature is by Key over ConfirmMessage(genesis, EntryHash, Sequence, Status).
	Signature []byte
	Err       error
}

// ConfirmMessage is the exact bytes a replica signs to confirm an entry. The genesis
// hash binds the reply to one chain, so it cannot be replayed into another queue.
func ConfirmMessage(genesis, entryHash [32]byte, sequence uint64, status byte) []byte {
	msg := make([]byte, 0, len(confirmDomain)+32+32+8+1)
	msg = append(msg, confirmDomain...)
	msg = append(msg, genesis[:]...)
	msg = append(msg, entryHash[:]...)
	msg = binary.BigEndian.AppendUint64(msg, sequence)
	msg = append(msg, status)
	return msg
}

// ConfirmAppend decides whether an append is confirmed. A reply counts once per
// distinct replica of the queue's own set, only if it signed StatusConfirmed over
// this genesis, entry hash and sequence, and has no error. Fewer than W votes is
// ErrNoQuorum.
func ConfirmAppend(w int, genesis [32]byte, replicaSet [][32]byte, entryHash [32]byte, sequence uint64, replies []ReplicaReply) error {
	if w <= 0 {
		return errors.New("queuestore: W must be at least 1")
	}
	inSet := make(map[[32]byte]bool, len(replicaSet))
	for _, k := range replicaSet {
		inSet[k] = true
	}
	voted := make(map[[32]byte]bool)
	for _, r := range replies {
		if r.Err != nil || r.Status != StatusConfirmed {
			continue
		}
		if !inSet[r.Key] || voted[r.Key] {
			continue
		}
		if r.EntryHash != entryHash || r.Sequence != sequence {
			continue
		}
		msg := ConfirmMessage(genesis, entryHash, sequence, r.Status)
		if !ed25519.Verify(ed25519.PublicKey(r.Key[:]), msg, r.Signature) {
			continue
		}
		voted[r.Key] = true
	}
	if len(voted) < w {
		return fmt.Errorf("%w: %d of %d durable votes", ErrNoQuorum, len(voted), w)
	}
	return nil
}
