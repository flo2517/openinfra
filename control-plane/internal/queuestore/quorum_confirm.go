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

// ReplicaRef is one replica of the queue's set: its node key and the provider account
// whose certificate names that key (the certificate is checked by the caller).
type ReplicaRef struct {
	Key      [32]byte
	Provider [32]byte
}

// ErrKeyClaimed is returned when one node key is listed for two providers. Such a set
// cannot be counted: a key that two providers claim would count twice (QG26).
var ErrKeyClaimed = errors.New("queuestore: a node key is claimed by two providers")

// ConfirmAppend decides whether an append is confirmed. A vote is counted once per
// provider account (QG26): one provider with three node keys is one vote. A reply
// counts only if it is from a key of the queue's set, signed StatusConfirmed over this
// genesis, entry hash and sequence, and has no error. Fewer than W providers is
// ErrNoQuorum.
func ConfirmAppend(w int, genesis [32]byte, replicaSet []ReplicaRef, entryHash [32]byte, sequence uint64, replies []ReplicaReply) error {
	if w <= 0 {
		return errors.New("queuestore: W must be at least 1")
	}
	provider := make(map[[32]byte][32]byte, len(replicaSet))
	for _, r := range replicaSet {
		if p, ok := provider[r.Key]; ok && p != r.Provider {
			return ErrKeyClaimed
		}
		provider[r.Key] = r.Provider
	}
	voted := make(map[[32]byte]bool) // providers that voted
	seenKey := make(map[[32]byte]bool)
	for _, r := range replies {
		if r.Err != nil || r.Status != StatusConfirmed {
			continue
		}
		p, inSet := provider[r.Key]
		if !inSet || seenKey[r.Key] || voted[p] {
			continue
		}
		if r.EntryHash != entryHash || r.Sequence != sequence {
			continue
		}
		msg := ConfirmMessage(genesis, entryHash, sequence, r.Status)
		if !ed25519.Verify(ed25519.PublicKey(r.Key[:]), msg, r.Signature) {
			continue
		}
		seenKey[r.Key] = true
		voted[p] = true
	}
	if len(voted) < w {
		return fmt.Errorf("%w: %d of %d provider votes", ErrNoQuorum, len(voted), w)
	}
	return nil
}
