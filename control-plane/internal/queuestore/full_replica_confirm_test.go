package queuestore

import (
	"errors"
	"testing"
)

// A full replica confirms nothing, so a send counts it as no vote: four durable confirmations of five confirm
// the entry, and two do not. The send never counts fewer copies than its W.
func TestAFullReplicaIsNoVoteAndTheSendStillNeedsW(t *testing.T) {
	a, b, c, d, e := newReplica(1), newReplica(2), newReplica(3), newReplica(4), newReplica(5)
	set := keysOf(a, b, c, d, e)
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, []ReplicaReply{a.ok(7), b.ok(7), c.ok(7), d.ok(7)}); err != nil {
		t.Fatalf("four confirmations with one full replica must confirm W=3: %v", err)
	}
	if err := ConfirmAppend(3, testGenesis, set, testHash, 7, []ReplicaReply{a.ok(7), b.ok(7)}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("two confirmations with three full replicas must not confirm: %v", err)
	}
}
