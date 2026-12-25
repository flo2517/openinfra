package queuenode

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
)

// settlePeer is a healthy replica in process that answers SettledState: its answer is built from its own store
// and signed as the node signs it.
type settlePeer struct {
	*testPeer
	consumers [][32]byte
}

func (p *settlePeer) Settled(_ context.Context, q SettledQuery) (SettledAnswer, error) {
	if p.down {
		return SettledAnswer{}, errors.New("down")
	}
	first, lines, err := p.store.SettledView(q.QueueID, q.Producer, q.From, q.Count, p.consumers)
	if err != nil {
		return SettledAnswer{}, err
	}
	const height = 1000
	msg := queuestore.SettledMessage(repairGenesis, p.prov, q.QueueID, q.Producer, q.Challenge, height, first,
		p.consumers, lines)
	return SettledAnswer{Key: p.nodeKey, Provider: p.prov, Height: height, First: first, Certificate: p.cert,
		Signature: ed25519.Sign(p.signKey, msg), Consumers: p.consumers, Lines: lines}, nil
}

// settleWorld is a five-provider world where the behind replica holds the chain (sequences 1 to 3) and the
// four others hold it too. Each peer's consumer states are set by the test.
func settleWorld(t *testing.T) (*repairWorld, *Repairer, [][32]byte) {
	t.Helper()
	w := newRepairWorld(t, 3)
	local := newBehindStore(t)
	for _, b := range w.chain {
		if err := local.Append(b.Entry, b.Signature, b.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	r := w.behind(t, local)
	consumers := queuestore.SortConsumers([][32]byte{{0xC1}})
	var peers []RepairPeer
	for _, p := range w.peers {
		peers = append(peers, &settlePeer{testPeer: p, consumers: consumers})
	}
	r.Peers = peers
	return w, r, consumers
}

// setPeerState records, on one peer, the state a consumer holds for a sequence.
func setPeerState(t *testing.T, w *repairWorld, peer int, seq uint64, dead bool) {
	t.Helper()
	h, err := queueentry.EntryHash(w.chain[seq-1].Entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.peers[peer].store.ApplySettled(w.queueID, w.producerKey(), [32]byte{0xC1}, seq, h, dead); err != nil {
		t.Fatal(err)
	}
}

// Three providers saying "acked" settle the sequence here, once; a fourth saying nothing changes nothing.
func TestSettleRoundWritesWhatThreeProvidersAgreeOn(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for peer := 0; peer < 3; peer++ {
		setPeerState(t, w, peer, 1, false)
	}
	written, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 3, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if written != 1 {
		t.Fatalf("three acked answers must settle sequence 1 once, wrote %d", written)
	}
	if got := r.Store.DeadLetters(w.queueID, w.producerKey(), consumers[0]); len(got) != 0 {
		t.Fatalf("an acked state must not dead-letter, got %v", got)
	}
	again, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 3, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if again != 0 {
		t.Fatalf("a settled state must not be written twice, wrote %d", again)
	}
}

// Two acked and two open settle nothing: acked has no three, and only two say acked or dead.
func TestSettleRoundSettlesNothingWhenTwoAgreeAndTwoAreOpen(t *testing.T) {
	w, r, consumers := settleWorld(t)
	setPeerState(t, w, 0, 1, false)
	setPeerState(t, w, 1, 1, false)
	written, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 3, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if written != 0 {
		t.Fatalf("two acked and two open must settle nothing, wrote %d", written)
	}
}

// Two acked and two dead: neither value has three, but four providers say acked or dead for the hash, so rule 3
// dead-letters the entry (it stays readable here). Acked and dead each with three would settle nothing.
func TestSettleRoundDeadLettersOnATwoTwoSplitByRuleThree(t *testing.T) {
	w, r, consumers := settleWorld(t)
	setPeerState(t, w, 0, 1, false)
	setPeerState(t, w, 1, 1, false)
	setPeerState(t, w, 2, 1, true)
	setPeerState(t, w, 3, 1, true)
	written, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 3, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if written != 1 {
		t.Fatalf("two acked and two dead must dead-letter by rule 3, wrote %d", written)
	}
	if got := r.Store.DeadLetters(w.queueID, w.producerKey(), consumers[0]); len(got) != 1 || got[0] != 1 {
		t.Fatalf("sequence 1 must be the dead letter, got %v", got)
	}
}

// Three providers saying "dead" dead-letter the sequence for that consumer.
func TestSettleRoundDeadLettersWhenThreeSayDead(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for peer := 1; peer < 4; peer++ {
		setPeerState(t, w, peer, 2, true)
	}
	written, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 3, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if written != 1 {
		t.Fatalf("three dead answers must dead-letter sequence 2 once, wrote %d", written)
	}
	if got := r.Store.DeadLetters(w.queueID, w.producerKey(), consumers[0]); len(got) != 1 || got[0] != 2 {
		t.Fatalf("sequence 2 must be the dead letter, got %v", got)
	}
}
