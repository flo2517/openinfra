package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// ackWorld is a world where every replica holds entry X at sequence 1 and a
// consumer record names it as opened: the state after a delivery.
type ackWorld struct {
	w       *quorumWorld
	x       storedEntry
	recPath string
	rec     consumerRecord
}

func newAckWorld(t *testing.T, p *compositesig.PrivateKey, holders int, nodes int) *ackWorld {
	t.Helper()
	x := signedEntry(t, p, 1, 5, []byte("acked message"))
	held := make([][]storedEntry, nodes)
	for i := 0; i < holders; i++ {
		held[i] = []storedEntry{x}
	}
	w := newQuorumWorld(t, p, held...)
	eh, err := queueentry.EntryHash(x.e)
	if err != nil {
		t.Fatal(err)
	}
	producer := p.ShortID()
	recPath := consumerRecordPath(w.flags.wallet, []byte("orders"))
	rec := consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producer[:]),
		Delivered: &consumerEntry{Sequence: 1, EntryHash: hex.EncodeToString(eh[:])}}
	return &ackWorld{w: w, x: x, recPath: recPath, rec: rec}
}

// read creates the leases on the given replicas by receiving from them.
func (a *ackWorld) receiveOn(t *testing.T, idx ...int) {
	t.Helper()
	// A lease comes from a receive with visibility; the read itself takes none.
	lease := &queuev1.ReceiveRequest{QueueId: a.w.req.QueueId, ProducerKey: a.w.req.ProducerKey,
		VisibilityBlocks: 10, MaxReceives: 3}
	for _, i := range idx {
		if _, err := receiveFrom(a.w.flags, lease)(a.w.replicas[i]); err != nil {
			t.Fatalf("receive on replica %d: %v", i, err)
		}
	}
}

func (a *ackWorld) ack(t *testing.T, rec *consumerRecord, quorum int, fn func(replicaRef, uint64, [32]byte) error) error {
	t.Helper()
	if fn == nil {
		fn = ackFrom(a.w.flags, []byte("orders"), a.w.producer.ShortID())
	}
	return finishAck(a.recPath, rec, a.w.replicas, quorum, 10*time.Second, fn)
}

// At a quorum the entry is acknowledged in the record, and the replicas that did
// not accept are owed.
func TestAckAcknowledgesAtAQuorumAndOwesTheRest(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 2, 3) // replica 2 does not hold the entry: its ack is refused
	a.receiveOn(t, 0, 1)
	if err := a.ack(t, &a.rec, 2, nil); err != nil {
		t.Fatalf("a quorum must acknowledge: %v", err)
	}
	if a.rec.AckedSequence != 1 || a.rec.Delivered != nil {
		t.Fatalf("record after a quorum ack = %+v", a.rec)
	}
	if len(a.rec.Owed) != 1 || a.rec.Owed[0].Replica != a.w.replicas[2].providerHex || a.rec.Owed[0].Sequence != 1 {
		t.Fatalf("the replica that did not accept must be owed, got %+v", a.rec.Owed)
	}
}

// A late replica is retried on the next run. Once it accepts, the debt is cleared.
func TestLateReplicaIsRetriedOnTheNextRun(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 2, 3)
	a.receiveOn(t, 0, 1)
	if err := a.ack(t, &a.rec, 2, nil); err != nil {
		t.Fatal(err)
	}
	late := a.w.replicas[2].providerHex
	var retried []string
	accept := func(r replicaRef, seq uint64, _ [32]byte) error {
		retried = append(retried, r.providerHex)
		return nil
	}
	if err := finishAck(a.recPath, &a.rec, a.w.replicas, 2, 10*time.Second, accept); err != nil {
		t.Fatal(err)
	}
	if len(retried) != 1 || retried[0] != late {
		t.Fatalf("the next run must retry the owed replica, retried %v", retried)
	}
	if len(a.rec.Owed) != 0 {
		t.Fatalf("an accepted retry must clear the debt, still owed %+v", a.rec.Owed)
	}
	if _, err := loadConsumerRecord(a.recPath, []byte("orders"), p.ShortID()); err != nil {
		t.Fatal(err)
	}
}

// Below a quorum the entry stays opened: nothing is acknowledged, and the next
// run finishes it. Nothing moves past it.
func TestBelowQuorumTheEntryStaysOpened(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 1, 3) // only replica 0 holds the entry, so one accepted ack
	a.receiveOn(t, 0)
	err := a.ack(t, &a.rec, 2, nil)
	if err == nil || !strings.Contains(err.Error(), "below the write quorum") {
		t.Fatalf("below a quorum the ack must refuse, got %v", err)
	}
	if a.rec.AckedSequence != 0 || a.rec.Delivered == nil || a.rec.Delivered.Sequence != 1 {
		t.Fatalf("below a quorum the record must stay opened, got %+v", a.rec)
	}
	stored, err := loadConsumerRecord(a.recPath, []byte("orders"), p.ShortID())
	if err != nil || stored.Delivered == nil {
		t.Fatalf("the opened entry must be saved: %+v %v", stored, err)
	}
}

// While an opened entry is unacknowledged at a quorum, a read is refused before
// any replica is asked for a new message.
func TestReadIsRefusedWhileAnOpenedEntryIsUnacknowledged(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 1, 3)
	if err := a.ack(t, &a.rec, 2, nil); err == nil {
		t.Fatal("setup: only one replica holds the entry, so the ack must not reach a quorum")
	}
	if err := saveConsumerRecord(a.recPath, a.rec); err != nil {
		t.Fatal(err)
	}
	loaded := quorumPolicyOf(a.w)
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return loaded, nil }
	defer func() { recoverPolicyLoader = prev }()
	var out bytes.Buffer
	src := quorumSource{bundlePath: "unused", chainURL: "unused", timeout: 10 * time.Second}
	for _, r := range a.w.replicas {
		src.addresses = append(src.addresses, replicaRef{providerHex: r.providerHex, provider: r.provider, addr: r.addr})
	}
	err := receiveQuorum(&out, &a.w.flags, []byte("orders"), a.w.req, src, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a read with an opened, unacked entry must refuse, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a refused read must print nothing, got %q", out.String())
	}
}

func quorumPolicyOf(w *quorumWorld) recoverPolicy {
	ids := make([][32]byte, 0, len(w.replicas))
	for _, r := range w.replicas {
		ids = append(ids, r.provider)
	}
	return recoverPolicy{replicas: ids, quorum: 2}
}

// Amendment 5: once a queue has been read through its policy, the plain
// single-node ack refuses, so the weaker path is not used by mistake.
func TestPlainAckRefusesAfterAQuorumRecord(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 3, 3)
	a.rec.Quorum = true
	if err := saveConsumerRecord(a.recPath, a.rec); err != nil {
		t.Fatal(err)
	}
	args := []string{"--wallet", a.w.flags.wallet, "--agent", a.w.replicas[0].addr,
		"--genesis-hex", a.w.flags.genesisHex, "--provider-hex", a.w.replicas[0].providerHex,
		"--lease-id", "7", "--queue-id-hex", hex.EncodeToString([]byte("orders")),
		"--producer-hex", hex.EncodeToString(producerShortIDBytes(p)), "--sequence", "1"}
	var out bytes.Buffer
	err := runQueueAck(args, &out)
	if err == nil || !strings.Contains(err.Error(), "--bundle") {
		t.Fatalf("the plain ack must refuse a quorum queue, got %v", err)
	}
}

func producerShortIDBytes(p *compositesig.PrivateKey) []byte {
	id := p.ShortID()
	return id[:]
}
