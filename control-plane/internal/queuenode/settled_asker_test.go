package queuenode

import (
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

func hashOf(b byte) [32]byte { return [32]byte{b, 1} }

func vote(p byte, h [32]byte, state byte) settledVote {
	return settledVote{provider: [32]byte{p}, hash: h, state: state}
}

// Rule 3, the exact case the review named: one provider says acked and one says dead. Two providers are not
// three, so nothing is settled.
func TestOneAckedAndOneDeadSettleNothing(t *testing.T) {
	held := hashOf(7)
	if _, ok := decideSettled(held, []settledVote{
		vote(1, held, queuestore.SettledAcked), vote(2, held, queuestore.SettledDead)}); ok {
		t.Fatal("one acked and one dead-lettered must not settle an entry")
	}
}

// Rule 3: no value has three, but three providers say acked or dead for this hash: dead-lettered.
func TestThreeMixedSayingSettledAreDeadLettered(t *testing.T) {
	held := hashOf(7)
	state, ok := decideSettled(held, []settledVote{
		vote(1, held, queuestore.SettledAcked), vote(2, held, queuestore.SettledDead), vote(3, held, queuestore.SettledDead)})
	if !ok || state != queuestore.SettledDead {
		t.Fatalf("three providers saying acked or dead: got state %d ok %v, want dead", state, ok)
	}
}

// Rule 4: three providers saying acked for this hash settle it as acked.
func TestThreeAckedSettleAsAcked(t *testing.T) {
	held := hashOf(7)
	state, ok := decideSettled(held, []settledVote{
		vote(1, held, queuestore.SettledAcked), vote(2, held, queuestore.SettledAcked), vote(3, held, queuestore.SettledAcked)})
	if !ok || state != queuestore.SettledAcked {
		t.Fatalf("got state %d ok %v, want acked", state, ok)
	}
}

// A conflict with three on each side settles nothing.
func TestAConflictOfThreeAgainstThreeSettlesNothing(t *testing.T) {
	held := hashOf(7)
	var votes []settledVote
	for p := byte(1); p <= 3; p++ {
		votes = append(votes, vote(p, held, queuestore.SettledAcked), vote(p+3, held, queuestore.SettledDead))
	}
	if _, ok := decideSettled(held, votes); ok {
		t.Fatal("three acked and three dead-lettered must settle nothing")
	}
}

// A vote for another hash does not count, and a provider counts once.
func TestOtherHashesAndRepeatsDoNotCount(t *testing.T) {
	held := hashOf(7)
	other := hashOf(8)
	if _, ok := decideSettled(held, []settledVote{
		vote(1, other, queuestore.SettledAcked), vote(2, other, queuestore.SettledAcked), vote(3, other, queuestore.SettledAcked)}); ok {
		t.Fatal("votes for another entry hash settled this replica's entry")
	}
	if _, ok := decideSettled(held, []settledVote{
		vote(1, held, queuestore.SettledAcked), vote(1, held, queuestore.SettledAcked), vote(1, held, queuestore.SettledAcked)}); ok {
		t.Fatal("one provider counted three times")
	}
}

// Limits, before anything is kept: the count, the consumers in order, the sequence of each line, and the
// number of states per line.
func TestSettledShapeIsCheckedBeforeAnythingIsKept(t *testing.T) {
	c1, c2 := [32]byte{1}, [32]byte{2}
	consumers := [][32]byte{c1, c2}
	q := SettledQuery{From: 5, Count: 2}
	good := SettledAnswer{Consumers: consumers, Lines: []queuestore.SettledLine{
		{Sequence: 5, States: []byte{0, 1}}, {Sequence: 6, States: []byte{0, 0}}}}
	if err := checkSettledShape(good, q, consumers); err != nil {
		t.Fatalf("a good shape refused: %v", err)
	}
	short := good
	short.Lines = good.Lines[:1]
	if checkSettledShape(short, q, consumers) == nil {
		t.Fatal("a line short of the count was kept")
	}
	shifted := good
	shifted.Lines = []queuestore.SettledLine{{Sequence: 6, States: []byte{0, 0}}, {Sequence: 7, States: []byte{0, 0}}}
	if checkSettledShape(shifted, q, consumers) == nil {
		t.Fatal("lines out of the asked sequences were kept")
	}
	other := good
	other.Consumers = [][32]byte{c2, c1}
	if checkSettledShape(other, q, consumers) == nil {
		t.Fatal("another consumer order was kept")
	}
	bad := good
	bad.Lines = []queuestore.SettledLine{{Sequence: 5, States: []byte{0}}, {Sequence: 6, States: []byte{0, 0}}}
	if checkSettledShape(bad, q, consumers) == nil {
		t.Fatal("a line with too few states was kept")
	}
	unknown := good
	unknown.Lines = []queuestore.SettledLine{{Sequence: 5, States: []byte{0, 9}}, {Sequence: 6, States: []byte{0, 0}}}
	if checkSettledShape(unknown, q, consumers) == nil {
		t.Fatal("an unknown state was kept")
	}
}
