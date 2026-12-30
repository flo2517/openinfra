package queuenode

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// otherEntryPeer votes for another entry than the one the others hold.
type otherEntryPeer struct{ *testPeer }

func (p otherEntryPeer) Answer(_ context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	hash := [32]byte{9}
	sig := ed25519.Sign(p.signKey, queuestore.RepairAnswerMessage(repairGenesis, p.prov, q.QueueID, q.Challenge, hash, q.Sequence, p.height))
	return queuestore.RepairAnswer{Key: p.nodeKey, Provider: p.prov, EntryHash: hash, Height: p.height, Signature: sig, Certificate: p.cert}, true, nil
}

// One replica's answer, whatever it says, neither shortens the wait below what the three others need nor
// makes it longer. This replica's own head starts four blocks behind and catches up.
func TestOneReplicaDoesNotMoveTheWait(t *testing.T) {
	for _, c := range []struct {
		name  string
		first uint64
		other bool
	}{
		{"the same height", 1000, false},
		{"a very old height", 1, false},
		{"a height far ahead", 1 << 40, false},
		{"another entry", 1000, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newRepairWorld(t, 1)
			for i, h := range []uint64{c.first, 1000, 1000, 1001} {
				w.peers[i].height = h
			}
			r := w.behind(t, newBehindStore(t))
			if c.other {
				r.Peers[0] = otherEntryPeer{w.peers[0]}
			}
			began := time.Now()
			r.Head = func() (uint64, error) { return 996 + uint64(time.Since(began)/(500*time.Millisecond)), nil }
			if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 1); err != nil {
				t.Fatalf("repair: %v", err)
			}
			if took := time.Since(began); took > RepairHeadWait/2 {
				t.Fatalf("the repair waited %s", took)
			}
		})
	}
}
