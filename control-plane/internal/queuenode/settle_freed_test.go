package queuenode

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
)

// goneSettlePeer answers as a replica that has freed its oldest entries: its first retained sequence is past
// them, and it does not hold them. The answer is signed the way a node signs it, with that first sequence.
type goneSettlePeer struct {
	*settlePeer
	first uint64
	// hideBelow marks every line below it as not held, as a replica that has not caught up shows it.
	hideBelow uint64
}

func (p *goneSettlePeer) Settled(ctx context.Context, q SettledQuery) (SettledAnswer, error) {
	a, err := p.settlePeer.Settled(ctx, q)
	if err != nil {
		return a, err
	}
	for i := range a.Lines {
		if a.Lines[i].Sequence < p.first || a.Lines[i].Sequence < p.hideBelow {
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

// lateSettlePeer is a replica that has not caught up: it does not hold sequence 1 yet, and its first retained
// sequence is 1, not above it. Three such providers must not free the entry (QG225).
func TestLateProvidersDoNotFreeAnEntry(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for i := 0; i < 3; i++ {
		r.Peers[i] = &goneSettlePeer{settlePeer: r.Peers[i].(*settlePeer), first: 1, hideBelow: 2}
	}
	if _, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 1, consumers); err != nil {
		t.Fatal(err)
	}
	if r.Store.IsFreedElsewhere(w.queueID, w.producerKey(), 1) {
		t.Fatal("providers that are merely late must not free an entry; the store would lose unread messages")
	}
	if _, err := r.Store.Get(w.queueID, w.producerKey(), 1); err != nil {
		t.Fatalf("the entry must still be held here: %v", err)
	}
}

// QG228: the freed mark is logged once. A later pass over the same entry (the walk comes back, or the entry waits
// for retention) must not log it again.
func TestFreedMarkIsLoggedOnceAcrossPasses(t *testing.T) {
	w, r, consumers := settleWorld(t)
	for i := 0; i < 3; i++ {
		r.Peers[i] = &goneSettlePeer{settlePeer: r.Peers[i].(*settlePeer), first: 2}
	}
	var lines []string
	r.Logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	for pass := 0; pass < 3; pass++ {
		if _, err := r.SettleRound(context.Background(), w.queueID, w.producerKey(), 1, 1, consumers); err != nil {
			t.Fatal(err)
		}
	}
	freed := 0
	for _, l := range lines {
		if strings.Contains(l, "is gone at") {
			freed++
		}
	}
	if freed != 1 {
		t.Fatalf("the freed mark must be logged once across three passes, logged %d times", freed)
	}
}
