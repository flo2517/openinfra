package queuenode

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

// goneSettlePeer answers as a replica that has freed its oldest entries: its first retained sequence is past
// them, and it does not hold them. The answer is signed the way a node signs it, with that first sequence.
type goneSettlePeer struct {
	*settlePeer
	first uint64
}

func (p *goneSettlePeer) Settled(ctx context.Context, q SettledQuery) (SettledAnswer, error) {
	a, err := p.settlePeer.Settled(ctx, q)
	if err != nil {
		return a, err
	}
	for i := range a.Lines {
		if a.Lines[i].Sequence < p.first {
			a.Lines[i].Held = false
		}
	}
	a.First = p.first
	const height = 1000
	msg := queuestore.SettledMessage(repairGenesis, p.prov, q.QueueID, q.Producer, q.Challenge, height, a.First,
		p.consumers, a.Lines)
	a.Height = height
	a.Signature = ed25519.Sign(p.signKey, msg)
	return a, nil
}

// Three providers that say sequence 1 is gone (their first retained sequence is 2) mark it freed here, and no
// consumer state is written for it. Two of them are not enough.
func TestSettleRoundMarksFreedElsewhereOnThreeProviders(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for i := 0; i < 3; i++ {
		r.Peers[i] = &goneSettlePeer{settlePeer: r.Peers[i].(*settlePeer), first: 2}
	}
	written, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 1, consumers)
	if err != nil {
		t.Fatal(err)
	}
	if written != 0 {
		t.Fatalf("a freed entry must write no consumer state, wrote %d", written)
	}
	if !r.Store.IsFreedElsewhere(w.queueID, w.producerKey(), 1) {
		t.Fatal("three providers say sequence 1 is gone: it must be marked freed here")
	}
}

func TestSettleRoundDoesNotMarkOnTwoProviders(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for i := 0; i < 2; i++ {
		r.Peers[i] = &goneSettlePeer{settlePeer: r.Peers[i].(*settlePeer), first: 2}
	}
	if _, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 1, consumers); err != nil {
		t.Fatal(err)
	}
	if r.Store.IsFreedElsewhere(w.queueID, w.producerKey(), 1) {
		t.Fatal("two providers are not enough for rule 4")
	}
}
