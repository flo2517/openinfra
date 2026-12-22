package queuerecovery

import (
	"errors"
	"testing"
)

var pend = [32]byte{7}
var other = [32]byte{8}

func ans(name string, held bool, digest [32]byte, height uint64) Answer {
	return Answer{Replica: name, Held: held, Digest: digest, FinalizedHeight: height}
}

func unreachable(name string) Answer { return Answer{Replica: name, Err: errors.New("down")} }

func TestSentWhenAQuorumHoldsTheDigest(t *testing.T) {
	d := Decide(pend, 500, 3, 5, []Answer{ans("a", true, pend, 100), ans("b", true, pend, 100), ans("c", true, pend, 100), ans("d", false, [32]byte{}, 100), ans("e", false, [32]byte{}, 100)})
	if d.Verdict != Sent {
		t.Fatalf("got %v: %s", d.Verdict, d.Detail)
	}
}

// A holder of another digest at the sequence is a fork: stop, never resend.
func TestForkStops(t *testing.T) {
	d := Decide(pend, 500, 3, 3, []Answer{ans("a", true, pend, 100), ans("b", true, other, 100), ans("c", false, [32]byte{}, 100)})
	if d.Verdict != Fork {
		t.Fatalf("got %v", d.Verdict)
	}
}

// Before the deadline, the replicas that answered nothing get the same bytes again.
func TestResendBeforeTheDeadline(t *testing.T) {
	d := Decide(pend, 500, 3, 3, []Answer{ans("a", true, pend, 100), ans("b", false, [32]byte{}, 100), ans("c", false, [32]byte{}, 100)})
	if d.Verdict != Resend || len(d.Nothing) != 2 {
		t.Fatalf("got %v %+v", d.Verdict, d)
	}
}

// Past the deadline on every replica, a holder short of quorum is under quorum, never sent.
func TestUnderQuorumAfterTheDeadline(t *testing.T) {
	d := Decide(pend, 500, 3, 5, []Answer{ans("a", true, pend, 600), ans("b", true, pend, 600), ans("c", false, [32]byte{}, 600), ans("d", false, [32]byte{}, 600), ans("e", false, [32]byte{}, 600)})
	if d.Verdict != UnderQuorum || d.Held != 2 {
		t.Fatalf("got %v held %d: %s", d.Verdict, d.Held, d.Detail)
	}
}

// Abandon only when every replica answers nothing and the deadline has passed at each.
func TestAbandonNeedsEveryReplicaPastTheDeadline(t *testing.T) {
	past := Decide(pend, 500, 3, 3, []Answer{ans("a", false, [32]byte{}, 600), ans("b", false, [32]byte{}, 600), ans("c", false, [32]byte{}, 600)})
	if past.Verdict != Abandon {
		t.Fatalf("got %v", past.Verdict)
	}
	// One replica still below the deadline could accept it: resend, not abandon.
	below := Decide(pend, 500, 3, 3, []Answer{ans("a", false, [32]byte{}, 600), ans("b", false, [32]byte{}, 600), ans("c", false, [32]byte{}, 400)})
	if below.Verdict != Resend {
		t.Fatalf("a replica below the deadline must keep the entry alive, got %v", below.Verdict)
	}
}

// A replica that does not answer keeps the client refusing, and it is named.
func TestUnansweredReplicaIsNamed(t *testing.T) {
	d := Decide(pend, 500, 3, 3, []Answer{ans("a", false, [32]byte{}, 600), ans("b", false, [32]byte{}, 600), unreachable("c")})
	if d.Verdict == Abandon || d.Verdict == Sent {
		t.Fatalf("an unanswered replica must never allow abandon or sent: %v", d.Verdict)
	}
	if len(d.Missing) != 1 || d.Missing[0] != "c" {
		t.Fatalf("missing = %v", d.Missing)
	}
}

// Past the deadline, an unanswered replica refuses (and is named) rather than abandoning.
func TestUnansweredAfterTheDeadlineRefuses(t *testing.T) {
	d := Decide(pend, 500, 3, 3, []Answer{ans("a", false, [32]byte{}, 600), ans("b", false, [32]byte{}, 600), unreachable("c")})
	if d.Verdict != Refuse {
		t.Fatalf("got %v: %s", d.Verdict, d.Detail)
	}
}

// QR1: the decision refuses unless the answers are the M distinct replicas and
// 1 <= W <= M. Each case below was a "sent" or a wrong verdict before the check.
func TestDecideRefusesAnswersThatAreNotThePolicyReplicaSet(t *testing.T) {
	pending := [32]byte{1}
	held := func(name string) Answer { return Answer{Replica: name, Held: true, Digest: pending} }
	cases := map[string]struct {
		quorum, total int
		answers       []Answer
	}{
		"quorum zero":                 {0, 2, []Answer{held("a"), held("b")}},
		"quorum above the set":        {4, 3, []Answer{held("a"), held("b"), held("c")}},
		"fewer answers than replicas": {2, 3, []Answer{held("a"), held("b")}},
		"one replica named twice":     {2, 2, []Answer{held("a"), held("a")}},
	}
	for name, c := range cases {
		d := Decide(pending, 500, c.quorum, c.total, c.answers)
		if d.Verdict != Refuse {
			t.Errorf("%s: verdict %v, want refuse (%s)", name, d.Verdict, d.Detail)
		}
	}
}
