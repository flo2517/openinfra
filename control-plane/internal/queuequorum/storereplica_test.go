package queuequorum

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuestore"
)

// flaky wraps a real store node and can be switched off, which models a lost
// node. A lost node refuses every call, as an unreachable one would.
type flaky struct {
	Replica
	mu   sync.Mutex
	down bool
}

func (f *flaky) setDown(d bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = d
}

func (f *flaky) isDown() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.down
}

func (f *flaky) Append(ctx context.Context, r Record) error {
	if f.isDown() {
		return errDown
	}
	return f.Replica.Append(ctx, r)
}

func (f *flaky) Tip(ctx context.Context, q []byte, p [32]byte) (uint64, error) {
	if f.isDown() {
		return 0, errDown
	}
	return f.Replica.Tip(ctx, q, p)
}

func (f *flaky) Fetch(ctx context.Context, q []byte, p [32]byte) ([]Record, error) {
	if f.isDown() {
		return nil, errDown
	}
	return f.Replica.Fetch(ctx, q, p)
}

// realNodes opens n real single-node stores, each in its own directory.
func realNodes(t *testing.T, n int) ([]*flaky, []*queuestore.Store) {
	t.Helper()
	block := uint64(0)
	var out []*flaky
	var stores []*queuestore.Store
	for i := 0; i < n; i++ {
		st, err := queuestore.Open(queuestore.Config{
			Enabled:     true,
			Dir:         filepath.Join(t.TempDir(), "node"),
			Now:         func() time.Time { return time.Unix(1_000_000, 0) },
			BlockHeight: func() uint64 { return block },
		})
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, st)
		out = append(out, &flaky{Replica: &StoreNode{NodeID: string(rune('a' + i)), Store: st}})
	}
	t.Cleanup(func() {
		for _, s := range stores {
			s.Close()
		}
	})
	return out, stores
}

func asReplicas(fs []*flaky) []Replica {
	var out []Replica
	for _, f := range fs {
		out = append(out, f)
	}
	return out
}

func TestReplicationOffByDefault(t *testing.T) {
	fs, _ := realNodes(t, 5)
	if _, err := NewReplicatedProducer(false, asReplicas(fs), 3); !errors.Is(err, ErrReplicationDisabled) {
		t.Fatalf("replication must be refused while off, got %v", err)
	}
	if _, err := NewReplicatedProducer(true, asReplicas(fs), 3); err != nil {
		t.Fatalf("enabled producer should build: %v", err)
	}
}

func TestQuorumWithTwoLostNodes(t *testing.T) {
	fs, stores := realNodes(t, 5)
	p := producer(t, asReplicas(fs), 3)
	recs := build(t, 3)
	fs[0].setDown(true)
	fs[1].setDown(true)
	for _, r := range recs {
		if _, err := p.Append(context.Background(), r.Entry, r.Signature, r.Ciphertext); err != nil {
			t.Fatalf("seq %d should reach quorum with two nodes lost: %v", r.Entry.Sequence, err)
		}
	}
	// Survivors hold the records, with ciphertext, on real disk.
	for _, s := range stores[2:] {
		got, err := s.Get(recs[0].Entry.QueueID, recs[0].Entry.ProducerKey, 3)
		if err != nil || !bytes.Equal(got.Ciphertext, recs[2].Ciphertext) {
			t.Fatalf("survivor missing seq 3: %v", err)
		}
	}
	// A lost node holds nothing.
	if tip := stores[0].Tip(recs[0].Entry.QueueID, recs[0].Entry.ProducerKey); tip != 0 {
		t.Fatalf("lost node should hold nothing, tip %d", tip)
	}
}

func TestForkRefusedByRealStores(t *testing.T) {
	fs, stores := realNodes(t, 5)
	p := producer(t, asReplicas(fs), 3)
	recs := build(t, 1)
	if _, err := p.Append(context.Background(), recs[0].Entry, recs[0].Signature, recs[0].Ciphertext); err != nil {
		t.Fatal(err)
	}
	fork := recs[0]
	fork.Entry.PayloadHash[0] ^= 0xff
	fork.Ciphertext = []byte("other")
	fork.Entry.CiphertextHash = sha256.Sum256(fork.Ciphertext)
	res, err := p.Append(context.Background(), fork.Entry, fork.Signature, fork.Ciphertext)
	if !errors.Is(err, ErrDegradedQuorum) {
		t.Fatalf("a fork must not reach quorum: %v", err)
	}
	if len(res.Forked) != 5 || len(res.Failed) != 0 {
		t.Fatalf("every real store holds the original, so all five must report as forked: %+v", res)
	}
	// The original is still what every node holds.
	got, _ := stores[0].Get(recs[0].Entry.QueueID, recs[0].Entry.ProducerKey, 1)
	if !bytes.Equal(got.Ciphertext, recs[0].Ciphertext) {
		t.Fatal("a refused fork changed the stored record")
	}
}

func TestLostNodeRepairedWithCiphertext(t *testing.T) {
	fs, stores := realNodes(t, 5)
	p := producer(t, asReplicas(fs), 3)
	recs := build(t, 4)
	fs[4].setDown(true)
	for _, r := range recs {
		if _, err := p.Append(context.Background(), r.Entry, r.Signature, r.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	fs[4].setDown(false)
	rep, err := p.Repair(context.Background(), recs[0].Entry.QueueID, recs[0].Entry.ProducerKey)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Repaired["e"] != 4 {
		t.Fatalf("want 4 records copied to e, got %+v", rep)
	}
	for _, r := range recs {
		got, err := stores[4].Get(r.Entry.QueueID, r.Entry.ProducerKey, r.Entry.Sequence)
		if err != nil || !bytes.Equal(got.Ciphertext, r.Ciphertext) || !bytes.Equal(got.Signature, r.Signature) {
			t.Fatalf("repaired seq %d differs: %v", r.Entry.Sequence, err)
		}
	}
}

func TestRepairedNodeSurvivesRestart(t *testing.T) { // the copied records are durable on disk
	block := uint64(0)
	dir := filepath.Join(t.TempDir(), "node")
	cfg := queuestore.Config{Enabled: true, Dir: dir, Now: func() time.Time { return time.Unix(1, 0) },
		BlockHeight: func() uint64 { return block }}
	st, err := queuestore.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	node := &StoreNode{NodeID: "solo", Store: st}
	recs := build(t, 2)
	for _, r := range recs {
		if err := node.Append(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	st2, err := queuestore.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if tip := st2.Tip(recs[0].Entry.QueueID, recs[0].Entry.ProducerKey); tip != 2 {
		t.Fatalf("restart lost copied records: tip %d", tip)
	}
}
