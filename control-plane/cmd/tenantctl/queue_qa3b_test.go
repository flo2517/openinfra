package main

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
)

// QA3b: a diverged replica (it holds another entry at the sequence) refuses the
// ack by hash. The quorum still acknowledges, and the diverged replica is owed.
// A retry is refused again, so the debt stays until the replica agrees.
func TestDivergedReplicaRefusesByHashAndIsOwed(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("the delivered message"))
	y := signedEntry(t, p, 1, 6, []byte("another message"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{y}, []storedEntry{x})
	eh, err := queueentry.EntryHash(x.e)
	if err != nil {
		t.Fatal(err)
	}
	producer := p.ShortID()
	recPath := consumerRecordPath(w.flags.wallet, []byte("orders"))
	rec := consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producer[:]),
		Delivered: &consumerEntry{Sequence: 1, EntryHash: hex.EncodeToString(eh[:])}, Attempts: 1, AttemptSeq: 1}
	ack := ackFrom(w.flags, []byte("orders"), producer)

	if err := finishAck(recPath, &rec, w.replicas, 2, 10*time.Second, ack, false); err != nil {
		t.Fatalf("two agreeing replicas are a quorum: %v", err)
	}
	if rec.AckedSequence != 1 || rec.Delivered != nil {
		t.Fatalf("the quorum must acknowledge the entry, record = %+v", rec)
	}
	diverged := w.replicas[1].providerHex
	if len(rec.Owed) != 1 || rec.Owed[0].Replica != diverged || rec.Owed[0].Sequence != 1 {
		t.Fatalf("the diverged replica must be owed, got %+v", rec.Owed)
	}

	// The retry is refused by hash again, so the debt stays.
	if err := finishOwed(recPath, &rec, w.replicas, ack); err != nil {
		t.Fatal(err)
	}
	if len(rec.Owed) != 1 {
		t.Fatalf("a refused retry must keep the debt, still owed %+v", rec.Owed)
	}
}

// QA3b: an ack from a replica that holds no lease for the sequence is still
// accepted when the hash matches. Nothing received in the ack path.
func TestAckNeedsNoLeaseWhenTheHashMatches(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("held"))
	w := newQuorumWorld(t, p, []storedEntry{x})
	eh, err := queueentry.EntryHash(x.e)
	if err != nil {
		t.Fatal(err)
	}
	ack := ackFrom(w.flags, []byte("orders"), p.ShortID())
	if err := ack(w.replicas[0], 1, eh, false); err != nil {
		t.Fatalf("a matching hash acks without a lease: %v", err)
	}
	var wrong [32]byte
	wrong[0] = eh[0] ^ 0xff
	if err := ack(w.replicas[0], 1, wrong, false); err == nil {
		t.Fatal("a wrong hash must be refused")
	}
}
