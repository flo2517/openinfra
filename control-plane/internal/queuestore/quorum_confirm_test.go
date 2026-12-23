package queuestore

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

var (
	testHash  = [32]byte{0xaa, 0x01}
	otherHash = [32]byte{0xbb, 0x02}
)

// A replica key from a seed, and its signed, durable, caught-up reply.
type replica struct {
	priv ed25519.PrivateKey
	pub  [32]byte
}

func newReplica(seed byte) replica {
	var s [32]byte
	s[0] = seed
	priv := ed25519.NewKeyFromSeed(s[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return replica{priv: priv, pub: pub}
}

func (r replica) reply(hash [32]byte, seq uint64) ReplicaReply {
	return ReplicaReply{Key: r.pub, EntryHash: hash, Sequence: seq,
		Signature: ed25519.Sign(r.priv, ConfirmMessage(hash, seq)), Durable: true, Caught: true}
}

func keysOf(rs ...replica) [][32]byte {
	out := make([][32]byte, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.pub)
	}
	return out
}

// S6: W=3 distinct durable signed replies confirm; an in-memory reply does not count.
func TestConfirmNeedsWDistinctDurableReplies(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	set := keysOf(a, b, c)
	ok := []ReplicaReply{a.reply(testHash, 7), b.reply(testHash, 7), c.reply(testHash, 7)}
	if err := ConfirmAppend(3, set, testHash, 7, ok); err != nil {
		t.Fatalf("three durable replies must confirm W=3: %v", err)
	}
	mem := c.reply(testHash, 7)
	mem.Durable = false
	if err := ConfirmAppend(3, set, testHash, 7, []ReplicaReply{a.reply(testHash, 7), b.reply(testHash, 7), mem}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("an in-memory reply must not confirm: %v", err)
	}
}

// S7: a replica that lost its disk and is not caught up does not vote.
func TestRecoveringReplicaDoesNotVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	rec := c.reply(testHash, 7)
	rec.Caught = false
	if err := ConfirmAppend(3, keysOf(a, b, c), testHash, 7, []ReplicaReply{a.reply(testHash, 7), b.reply(testHash, 7), rec}); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("a recovering replica must not count toward W: %v", err)
	}
}

// One replica answering three times is one vote, so it cannot reach W=3 alone.
func TestOneReplicaRepeatedIsOneVote(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	set := keysOf(a, b, c)
	replies := []ReplicaReply{a.reply(testHash, 7), a.reply(testHash, 7), a.reply(testHash, 7)}
	if err := ConfirmAppend(3, set, testHash, 7, replies); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("one replica three times must not reach W=3: %v", err)
	}
}

// Replies for other entries do not count: a signature over another hash or sequence
// is not a vote for this one, even from a replica in the set.
func TestRepliesForOtherEntriesDoNotCount(t *testing.T) {
	a, b, c := newReplica(1), newReplica(2), newReplica(3)
	set := keysOf(a, b, c)
	replies := []ReplicaReply{a.reply(testHash, 7), b.reply(otherHash, 7), c.reply(testHash, 8)}
	if err := ConfirmAppend(3, set, testHash, 7, replies); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("replies for other entries must not count: %v", err)
	}
}

// A key outside the queue's replica set, a bad signature, and an error do not vote.
func TestOutsiderBadSignatureAndErrorDoNotVote(t *testing.T) {
	a, b, c, outsider := newReplica(1), newReplica(2), newReplica(3), newReplica(9)
	set := keysOf(a, b, c)
	bad := c.reply(testHash, 7)
	bad.Signature[0] ^= 1
	failed := c.reply(testHash, 7)
	failed.Err = errors.New("disk full")
	for name, r := range map[string]ReplicaReply{
		"outsider": outsider.reply(testHash, 7),
		"bad sig":  bad,
		"error":    failed,
	} {
		if err := ConfirmAppend(3, set, testHash, 7, []ReplicaReply{a.reply(testHash, 7), b.reply(testHash, 7), r}); !errors.Is(err, ErrNoQuorum) {
			t.Fatalf("%s must not vote: %v", name, err)
		}
	}
}

// W=0 is refused, and more than W distinct votes still confirm.
func TestExtraVotesAndW(t *testing.T) {
	rs := []replica{newReplica(1), newReplica(2), newReplica(3), newReplica(4), newReplica(5)}
	var set [][32]byte
	var replies []ReplicaReply
	for _, r := range rs {
		set = append(set, r.pub)
		replies = append(replies, r.reply(testHash, 7))
	}
	if err := ConfirmAppend(3, set, testHash, 7, replies); err != nil {
		t.Fatalf("five distinct votes must confirm W=3: %v", err)
	}
	if err := ConfirmAppend(0, set, testHash, 7, replies); err == nil {
		t.Fatal("W=0 must be refused")
	}
}
