package queuestore

import (
	"errors"
	"testing"
)

func durable(name string) ReplicaReply {
	return ReplicaReply{Replica: name, Durable: true, Caught: true}
}

// S6: three durable replies confirm W=3; an in-memory reply does not count.
func TestConfirmNeedsWDurableReplies(t *testing.T) {
	if err := ConfirmAppend(3, []ReplicaReply{durable("a"), durable("b"), durable("c")}); err != nil {
		t.Fatalf("three durable replies must confirm W=3: %v", err)
	}
	memory := ReplicaReply{Replica: "c", Durable: false, Caught: true}
	if err := ConfirmAppend(3, []ReplicaReply{durable("a"), durable("b"), memory}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("an in-memory reply must not confirm: %v", err)
	}
}

// S7: a replica that lost its disk and is not yet caught up does not vote, even
// when its reply is durable.
func TestRecoveringReplicaDoesNotVote(t *testing.T) {
	recovering := ReplicaReply{Replica: "c", Durable: true, Caught: false}
	if err := ConfirmAppend(3, []ReplicaReply{durable("a"), durable("b"), recovering}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a recovering replica must not count toward W: %v", err)
	}
}

// A replica error does not count; W failures are reported as ErrNoQuorum.
func TestReplicaErrorDoesNotCount(t *testing.T) {
	failed := ReplicaReply{Replica: "c", Durable: true, Caught: true, Err: errors.New("disk full")}
	if err := ConfirmAppend(3, []ReplicaReply{durable("a"), durable("b"), failed}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("an erroring replica must not count: %v", err)
	}
}

// The count is over distinct replies: more than W durable replies still confirm.
func TestExtraReplicasConfirmWithoutLoweringW(t *testing.T) {
	replies := []ReplicaReply{durable("a"), durable("b"), durable("c"), durable("d"), durable("e")}
	if err := ConfirmAppend(3, replies); err != nil {
		t.Fatalf("five durable replies must confirm W=3: %v", err)
	}
	if err := ConfirmAppend(0, replies); err == nil {
		t.Fatal("W=0 must be refused")
	}
}
