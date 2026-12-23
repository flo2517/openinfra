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

// ReplicaReply is one replica's signed answer to an append.
type ReplicaReply struct {
	// Key is the replica's Ed25519 public key. It must be in the queue's replica set.
	Key [32]byte
	// EntryHash and Sequence name the entry the replica is confirming.
	EntryHash [32]byte
	Sequence  uint64
	// Signature is by Key over ConfirmMessage(EntryHash, Sequence).
	Signature []byte
	// Durable: the entry is fsynced to the replica's disk, not only held in memory
	// (ADR-084 rule 6, test S6).
	Durable bool
	// Caught: the replica is not recovering from a lost disk. A replica that lost
	// its disk does not vote until it has caught up (ADR-084 rule 7, test S7).
	Caught bool
	Err    error
}

// ConfirmMessage is the exact bytes a replica signs to confirm an entry.
func ConfirmMessage(entryHash [32]byte, sequence uint64) []byte {
	msg := make([]byte, 0, len(confirmDomain)+32+8)
	msg = append(msg, confirmDomain...)
	msg = append(msg, entryHash[:]...)
	msg = binary.BigEndian.AppendUint64(msg, sequence)
	return msg
}

// ConfirmAppend decides whether an append is confirmed. A reply counts once per
// distinct replica of the queue's own set, only if it is durable, caught up,
// error-free, signed by that replica over this entry hash and sequence. A replica
// answering several times, or replies for other entries, do not add votes.
// Fewer than W votes is ErrNoQuorum.
func ConfirmAppend(w int, replicaSet [][32]byte, entryHash [32]byte, sequence uint64, replies []ReplicaReply) error {
	if w <= 0 {
		return errors.New("queuestore: W must be at least 1")
	}
	inSet := make(map[[32]byte]bool, len(replicaSet))
	for _, k := range replicaSet {
		inSet[k] = true
	}
	msg := ConfirmMessage(entryHash, sequence)
	voted := make(map[[32]byte]bool)
	for _, r := range replies {
		if r.Err != nil || !r.Durable || !r.Caught {
			continue
		}
		if !inSet[r.Key] || voted[r.Key] {
			continue
		}
		if r.EntryHash != entryHash || r.Sequence != sequence {
			continue
		}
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
