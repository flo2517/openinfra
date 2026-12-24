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
const confirmDomain = "openinfra-queue-confirm-v2"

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
	// Signature is by Key over ConfirmMessage(genesis, provider, EntryHash, Sequence, Status),
	// for the provider it confirms for (QG47).
	Signature []byte
	Err       error
}

// ConfirmMessage is the exact bytes a replica signs to confirm an entry for one provider.
// The genesis hash binds the reply to one chain, so it cannot be replayed into another
// queue. The provider account is signed too (QG47): a node key that two providers claim
// signs for one of them, and only that one counts.
func ConfirmMessage(genesis, provider, entryHash [32]byte, sequence uint64, status byte) []byte {
	msg := make([]byte, 0, len(confirmDomain)+32+32+32+8+1)
	msg = append(msg, confirmDomain...)
	msg = append(msg, genesis[:]...)
	msg = append(msg, provider[:]...)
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

// ConfirmAppend decides whether an append is confirmed. A vote is counted once per
// provider account (QG26): one provider with three node keys is one vote. A node key that
// two providers list does not block anything (QG47): each reply is checked against every
// provider that lists its key, and it counts only for the provider whose message its
// signature verifies under. A reply counts only if it is from a key of the queue's set,
// signed StatusConfirmed over this genesis, provider, entry hash and sequence, and has no
// error. Fewer than W providers is ErrNoQuorum.
func ConfirmAppend(w int, genesis [32]byte, replicaSet []ReplicaRef, entryHash [32]byte, sequence uint64, replies []ReplicaReply) error {
	if w <= 0 {
		return errors.New("queuestore: W must be at least 1")
	}
	claims := make(map[[32]byte][][32]byte, len(replicaSet)) // node key -> providers listing it
	for _, r := range replicaSet {
		listed := false
		for _, p := range claims[r.Key] {
			if p == r.Provider {
				listed = true
				break
			}
		}
		if !listed {
			claims[r.Key] = append(claims[r.Key], r.Provider)
		}
	}
	voted := make(map[[32]byte]bool) // providers that voted
	answered := make(map[[32]byte]bool)
	for _, r := range replies {
		if r.Err != nil || r.Status != StatusConfirmed {
			continue
		}
		providers, inSet := claims[r.Key]
		if !inSet || answered[r.Key] {
			continue
		}
		if r.EntryHash != entryHash || r.Sequence != sequence {
			continue
		}
		for _, p := range providers {
			if voted[p] {
				continue
			}
			msg := ConfirmMessage(genesis, p, entryHash, sequence, r.Status)
			if ed25519.Verify(ed25519.PublicKey(r.Key[:]), msg, r.Signature) {
				voted[p] = true
				answered[r.Key] = true
				break
			}
		}
	}
	if len(voted) < w {
		return fmt.Errorf("%w: %d of %d provider votes", ErrNoQuorum, len(voted), w)
	}
	return nil
}
