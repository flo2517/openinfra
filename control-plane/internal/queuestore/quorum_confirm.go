package queuestore

import (
	"errors"
	"fmt"
)

// ErrNoQuorum is returned when fewer than W replicas confirmed a write durably.
// The write is not confirmed to the producer; it may still be repaired later.
var ErrNoQuorum = errors.New("queuestore: fewer than W replicas confirmed the entry durably")

// ReplicaReply is one replica's answer to an append.
type ReplicaReply struct {
	Replica string
	// Durable: the entry is fsynced to the replica's disk, not only held in memory
	// (ADR-084 rule 6, test S6).
	Durable bool
	// Caught: the replica is not recovering from a lost disk. A replica that lost
	// its disk does not vote until it has caught up (ADR-084 rule 7, test S7).
	Caught bool
	Err    error
}

// ConfirmAppend decides whether an append is confirmed. Only a reply that is
// durable, caught up and error-free counts toward W. Anything less is ErrNoQuorum.
func ConfirmAppend(w int, replies []ReplicaReply) error {
	if w <= 0 {
		return errors.New("queuestore: W must be at least 1")
	}
	votes := 0
	for _, r := range replies {
		if r.Err == nil && r.Durable && r.Caught {
			votes++
		}
	}
	if votes < w {
		return fmt.Errorf("%w: %d of %d durable votes", ErrNoQuorum, votes, w)
	}
	return nil
}
