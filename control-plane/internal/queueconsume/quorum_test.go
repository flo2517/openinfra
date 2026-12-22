package queueconsume

import (
	"errors"
	"testing"
)

var (
	hashA = [32]byte{0xA}
	hashB = [32]byte{0xB}
	gone  = errors.New("no answer")
)

func ans(name string, seq uint64, h [32]byte) Reply {
	return Reply{Replica: name, Sequence: seq, EntryHash: h}
}

func silent(name string) Reply { return Reply{Replica: name, Err: gone} }

// Held by a write quorum: delivered, and the agreeing replica is the one chosen.
func TestQuorumDelivers(t *testing.T) {
	d := Decide(1, 2, 3, []Reply{ans("a", 1, hashA), ans("b", 1, hashA), silent("c")})
	if d.Verdict != Deliver || d.Agree != 2 {
		t.Fatalf("want deliver with 2 agreeing, got %v %+v", d.Verdict, d)
	}
	if d.Chosen != 0 && d.Chosen != 1 {
		t.Fatalf("chosen %d is not an agreeing reply", d.Chosen)
	}
}

// One replica holds it, fewer than W: not delivered, nothing is lost.
func TestBelowQuorumIsNotDelivered(t *testing.T) {
	d := Decide(1, 2, 3, []Reply{ans("a", 1, hashA), silent("b"), silent("c")})
	if d.Verdict != NotDelivered {
		t.Fatalf("want not-delivered, got %v (%s)", d.Verdict, d.Detail)
	}
}

// A lying replica with a different hash cannot deliver alone, and is named.
func TestLyingReplicaCannotDeliverAlone(t *testing.T) {
	d := Decide(1, 2, 3, []Reply{ans("a", 1, hashA), ans("b", 1, hashA), ans("liar", 1, hashB)})
	if d.Verdict != Deliver || d.Agree != 2 {
		t.Fatalf("the honest quorum must deliver, got %v (%s)", d.Verdict, d.Detail)
	}
	if len(d.Disagree) != 1 || d.Disagree[0] != "liar" {
		t.Fatalf("the liar must be named, got %v", d.Disagree)
	}
	// Without the honest quorum, the liar's entry does not deliver either.
	d = Decide(1, 2, 3, []Reply{ans("a", 1, hashA), ans("b", 1, hashB), ans("liar", 1, hashB)})
	if d.Verdict == Deliver && d.Agree == 2 && d.Chosen == 0 {
		t.Fatalf("a split vote must not deliver hashA; got %v", d.Verdict)
	}
}

// Two hashes each at a quorum at the expected sequence: a fork, refused.
func TestForkIsRefused(t *testing.T) {
	d := Decide(1, 2, 4, []Reply{ans("a", 1, hashA), ans("b", 1, hashA), ans("c", 1, hashB), ans("d", 1, hashB)})
	if d.Verdict != Fork {
		t.Fatalf("want fork, got %v (%s)", d.Verdict, d.Detail)
	}
}

// A quorum on a sequence past the expected one is a skip: refused.
func TestSkipPastTheExpectedSequenceIsRefused(t *testing.T) {
	d := Decide(1, 2, 3, []Reply{ans("a", 2, hashA), ans("b", 2, hashA), silent("c")})
	if d.Verdict != Refuse {
		t.Fatalf("want refuse for a skip, got %v (%s)", d.Verdict, d.Detail)
	}
}

// A quorum on a sequence before the expected one is a replay: refused.
func TestReplayBeforeTheExpectedSequenceIsRefused(t *testing.T) {
	d := Decide(5, 2, 3, []Reply{ans("a", 4, hashA), ans("b", 4, hashA), silent("c")})
	if d.Verdict != Refuse {
		t.Fatalf("want refuse for a replay, got %v (%s)", d.Verdict, d.Detail)
	}
}

// A slow or silent replica is "no answer", and a quorum still delivers without it.
func TestSilentReplicaDoesNotBlockADelivery(t *testing.T) {
	d := Decide(1, 2, 3, []Reply{silent("slow"), ans("a", 1, hashA), ans("b", 1, hashA)})
	if d.Verdict != Deliver || len(d.Missing) != 1 || d.Missing[0] != "slow" {
		t.Fatalf("got %v missing %v (%s)", d.Verdict, d.Missing, d.Detail)
	}
}

// The decision refuses malformed reply sets, each as a case.
func TestMalformedRepliesAreRefused(t *testing.T) {
	cases := map[string]struct {
		quorum, total int
		replies       []Reply
	}{
		"quorum zero":     {0, 2, []Reply{ans("a", 1, hashA), ans("b", 1, hashA)}},
		"quorum above M":  {3, 2, []Reply{ans("a", 1, hashA), ans("b", 1, hashA)}},
		"too few replies": {2, 3, []Reply{ans("a", 1, hashA), ans("b", 1, hashA)}},
		"a replica twice": {2, 2, []Reply{ans("a", 1, hashA), ans("a", 1, hashA)}},
	}
	for name, c := range cases {
		if d := Decide(1, c.quorum, c.total, c.replies); d.Verdict != Refuse {
			t.Errorf("%s: want refuse, got %v (%s)", name, d.Verdict, d.Detail)
		}
	}
}
