package queuequorum

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// fakeNode is an in-memory replica with fault injection. It enforces the
// same append rule a real node must: sequence = tip+1 and prev hash = tip hash,
// with an identical retry accepted and a conflicting entry refused as a fork.
type fakeNode struct {
	id   string
	mu   sync.Mutex
	down bool
	// chains: queue|producer -> records in sequence order
	chains map[string][]Record
}

func newFake(id string) *fakeNode { return &fakeNode{id: id, chains: map[string][]Record{}} }

func (f *fakeNode) ID() string { return f.id }

func chainKey(queueID []byte, producer [32]byte) string {
	return fmt.Sprintf("%x|%x", queueID, producer)
}

var errDown = errors.New("node down")

func (f *fakeNode) setDown(d bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = d
}

func (f *fakeNode) Append(_ context.Context, r Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errDown
	}
	k := chainKey(r.Entry.QueueID, r.Entry.ProducerKey)
	chain := f.chains[k]
	seq := r.Entry.Sequence
	switch {
	case seq <= uint64(len(chain)):
		existing := chain[seq-1]
		if SameEntry(existing.Entry, r.Entry) && bytes.Equal(existing.Ciphertext, r.Ciphertext) {
			return ErrAlreadyStored
		}
		return ErrFork
	case seq != uint64(len(chain))+1:
		return fmt.Errorf("sequence %d skips the tip %d", seq, len(chain))
	}
	if len(chain) > 0 {
		prev, err := queueentry.EntryHash(chain[len(chain)-1].Entry)
		if err != nil {
			return err
		}
		if r.Entry.PrevEntryHash != prev {
			return errors.New("prev_entry_hash does not match the tip")
		}
	}
	f.chains[k] = append(chain, r)
	return nil
}

func (f *fakeNode) Tip(_ context.Context, queueID []byte, producer [32]byte) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return 0, errDown
	}
	return uint64(len(f.chains[chainKey(queueID, producer)])), nil
}

func (f *fakeNode) Fetch(_ context.Context, queueID []byte, producer [32]byte) ([]Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errDown
	}
	return append([]Record(nil), f.chains[chainKey(queueID, producer)]...), nil
}

// build returns n chained records for one producer on one queue.
func build(t *testing.T, n int) []Record {
	t.Helper()
	q := []byte("q-quorum")
	var pk [32]byte
	pk[0] = 7
	var out []Record
	var prev [32]byte
	for i := 1; i <= n; i++ {
		ct := []byte(fmt.Sprintf("ct-%d", i))
		e := queueentry.Entry{QueueID: q, ProducerKey: pk, Sequence: uint64(i), PrevEntryHash: prev,
			Group: []byte("g"), PayloadHash: [32]byte{byte(i)}, CiphertextHash: sha256.Sum256(ct), Deadline: uint64(100 + i)}
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Record{Entry: e, Signature: []byte{'s', byte(i)}, Ciphertext: ct})
		prev = h
	}
	return out
}

func fiveNodes() []Replica {
	return []Replica{newFake("a"), newFake("b"), newFake("c"), newFake("d"), newFake("e")}
}

func producer(t *testing.T, reps []Replica, w int) *Producer {
	t.Helper()
	p, err := NewProducer(reps, w)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewProducerEnforcesFloor(t *testing.T) {
	if _, err := NewProducer([]Replica{newFake("a"), newFake("b")}, 2); err == nil {
		t.Error("two replicas must be refused (ADR-060 Q6 floor)")
	}
	if _, err := NewProducer(fiveNodes(), 6); err == nil {
		t.Error("W above R must be refused")
	}
}

func TestAppendReachesQuorumWithTwoKilled(t *testing.T) { // R3 / ADR-070 §4
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 3)
	reps[0].(*fakeNode).setDown(true)
	reps[1].(*fakeNode).setDown(true)
	for _, r := range recs {
		res, err := p.Append(context.Background(), r.Entry, nil, r.Ciphertext)
		if err != nil {
			t.Fatalf("seq %d: want quorum with 2 of 5 down: %v", r.Entry.Sequence, err)
		}
		if len(res.Acked) != 3 {
			t.Fatalf("want 3 acks, got %v", res.Acked)
		}
	}
	// The acknowledged entries are readable from survivors.
	got, err := reps[2].(*fakeNode).Fetch(context.Background(), recs[0].Entry.QueueID, recs[0].Entry.ProducerKey)
	if err != nil || len(got) != 3 {
		t.Fatalf("survivor should hold 3 records, got %d err %v", len(got), err)
	}
}

func TestBelowQuorumIsDegradedNeverSuccess(t *testing.T) { // R4 / T2
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 1)
	for _, r := range reps[:3] {
		r.(*fakeNode).setDown(true)
	}
	_, err := p.Append(context.Background(), recs[0].Entry, nil, recs[0].Ciphertext)
	if !errors.Is(err, ErrDegradedQuorum) {
		t.Fatalf("want degraded-quorum, got %v", err)
	}
}

func TestForkIsRefusedByReplicas(t *testing.T) { // R1
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 1)
	if _, err := p.Append(context.Background(), recs[0].Entry, nil, recs[0].Ciphertext); err != nil {
		t.Fatal(err)
	}
	fork := recs[0]
	fork.Entry.PayloadHash[0] ^= 0xff
	res, err := p.Append(context.Background(), fork.Entry, nil, fork.Ciphertext)
	if !errors.Is(err, ErrDegradedQuorum) {
		t.Fatalf("a fork must not reach quorum, got %v", err)
	}
	if len(res.Forked) != 5 {
		t.Fatalf("all five replicas hold the other entry: want 5 forked, got %v", res.Forked)
	}
	if len(res.Failed) != 0 || len(res.Acked) != 0 {
		t.Fatalf("a fork must not appear as a generic failure or an ack: %+v", res)
	}
}

// Mismatched bytes are refused before any replica is contacted.
func TestCiphertextMismatchSendsNothing(t *testing.T) {
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 1)
	_, err := p.Append(context.Background(), recs[0].Entry, nil, []byte("not the committed bytes"))
	if err == nil {
		t.Fatal("a ciphertext that does not match ciphertext_hash must be refused")
	}
	for _, r := range reps {
		if n := len(r.(*fakeNode).chains); n != 0 {
			t.Fatalf("replica %s received data for a refused append", r.ID())
		}
	}
}

// ADR-070 §2 retry contract: a first attempt with only two acks (W=3) is
// degraded and the caller must retry the same sequence with identical bytes.
// The retry is counted as an ack wherever it already landed, and it completes
// the quorum once the other nodes are back.
func TestDegradedRetryWithIdenticalBytesCompletesQuorum(t *testing.T) {
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 1)
	for _, r := range reps[2:] {
		r.(*fakeNode).setDown(true)
	}
	res, err := p.Append(context.Background(), recs[0].Entry, recs[0].Signature, recs[0].Ciphertext)
	if !errors.Is(err, ErrDegradedQuorum) || len(res.Acked) != 2 {
		t.Fatalf("first attempt: want degraded with 2 acks, got %v acks %v", err, res.Acked)
	}
	for _, r := range reps[2:] {
		r.(*fakeNode).setDown(false)
	}
	res, err = p.Append(context.Background(), recs[0].Entry, recs[0].Signature, recs[0].Ciphertext)
	if err != nil {
		t.Fatalf("identical retry should complete the quorum: %v", err)
	}
	if len(res.Acked) != 5 {
		t.Fatalf("the two earlier replicas count their identical retry as an ack, want 5 acks, got %v", res.Acked)
	}
}

func TestIdenticalRetryCountsAsAck(t *testing.T) {
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 1)
	for i := 0; i < 2; i++ {
		res, err := p.Append(context.Background(), recs[0].Entry, nil, recs[0].Ciphertext)
		if err != nil || len(res.Acked) != 5 {
			t.Fatalf("attempt %d: want 5 acks, got %v err %v", i, res.Acked, err)
		}
	}
}

func TestRepairCopiesMissingTail(t *testing.T) { // R2
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 4)
	// Node e misses the last two entries.
	reps[4].(*fakeNode).setDown(true)
	for _, r := range recs {
		if _, err := p.Append(context.Background(), r.Entry, nil, r.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	reps[4].(*fakeNode).setDown(false)
	q, pk := recs[0].Entry.QueueID, recs[0].Entry.ProducerKey
	// Node e has nothing stored; repair must bring it to tip 4 with ciphertext.
	rep, err := p.Repair(context.Background(), q, pk)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Tip != 4 || rep.Repaired["e"] != 4 {
		t.Fatalf("want tip 4 and 4 copies to e, got %+v", rep)
	}
	got, _ := reps[4].(*fakeNode).Fetch(context.Background(), q, pk)
	for i, r := range got {
		if !bytes.Equal(r.Ciphertext, recs[i].Ciphertext) {
			t.Errorf("record %d: ciphertext not copied", i+1)
		}
	}
}

func TestRepairRefusesBrokenRun(t *testing.T) {
	reps := fiveNodes()
	p := producer(t, reps, 3)
	recs := build(t, 2)
	for _, r := range recs {
		if _, err := p.Append(context.Background(), r.Entry, nil, r.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	// Corrupt the best replica's stored chain so it no longer verifies.
	f := reps[0].(*fakeNode)
	k := chainKey(recs[0].Entry.QueueID, recs[0].Entry.ProducerKey)
	f.chains[k][1].Entry.PrevEntryHash[0] ^= 1
	reps[1].(*fakeNode).setDown(true)
	reps[2].(*fakeNode).setDown(true)
	reps[3].(*fakeNode).setDown(true)
	reps[4] = newFake("fresh")
	p2 := producer(t, []Replica{reps[0], reps[4], newFake("x")}, 2)
	if _, err := p2.Repair(context.Background(), recs[0].Entry.QueueID, recs[0].Entry.ProducerKey); err == nil {
		t.Fatal("a run that fails verification must not be copied")
	}
	if n := len(reps[4].(*fakeNode).chains); n != 0 {
		t.Errorf("fresh node received data from a broken run")
	}
}
