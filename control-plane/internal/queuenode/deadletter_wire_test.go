package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// ADR-060 Amendment 5, over the wire: the node dead-letters a sequence only for
// the lease's consumer, with the hash it stores, and lists the bodies only to
// that consumer.
func TestDeadLetterOverTheWire(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	hash, err := queueentry.EntryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], VisibilityBlocks: 10, MaxReceives: 3}
	if err := f.signed(t, PathReceive, rr, &queuev1.ReceiveResponse{}, f.caller, 7); err != nil {
		t.Fatalf("receive: %v", err)
	}

	// A hash that is not the stored entry's is refused on the wire.
	forged := make([]byte, 32)
	copy(forged, hash[:])
	forged[0] ^= 0xff
	bad := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, DeadLetter: true, EntryHash: forged}
	wantCode(t, f.signed(t, PathAck, bad, &queuev1.AckResponse{}, f.caller, 7), codes.NotFound, "forged dead-letter hash")

	// A wrong-length hash is an invalid argument.
	short := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, DeadLetter: true, EntryHash: []byte{1}}
	wantCode(t, f.signed(t, PathAck, short, &queuev1.AckResponse{}, f.caller, 7), codes.InvalidArgument, "short hash")

	// The right hash dead-letters it.
	good := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, DeadLetter: true, EntryHash: hash[:]}
	var ackResp queuev1.AckResponse
	if err := f.signed(t, PathAck, good, &ackResp, f.caller, 7); err != nil {
		t.Fatalf("dead-letter: %v", err)
	}
	if ackResp.Result != "dead-lettered" {
		t.Fatalf("result = %q, want dead-lettered", ackResp.Result)
	}

	// The consumer reads its dead letters with the body.
	dr := &queuev1.DeadLetterReadRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:]}
	var got queuev1.DeadLetterReadResponse
	if err := f.signed(t, PathDeadLetterRead, dr, &got, f.caller, 7); err != nil {
		t.Fatalf("dead-letter read: %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Sequence != 1 || string(got.Entries[0].Ciphertext) != "ciphertext-1" {
		t.Fatalf("dead-letter read = %+v", got.Entries)
	}

	// An admitted consumer presenting a lease it does not hold reads nothing:
	// lease 8 was never issued to it.
	wantCode(t, f.signed(t, PathDeadLetterRead, dr, &queuev1.DeadLetterReadResponse{}, f.caller, 8), codes.PermissionDenied, "admitted caller without the lease")

	// A stranger with a valid signature reads nothing.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	wantCode(t, f.signed(t, PathDeadLetterRead, dr, &queuev1.DeadLetterReadResponse{}, stranger, 7), codes.PermissionDenied, "non-consumer dead-letter read")

	// After the dead-letter, a plain ack of the same sequence is refused.
	plain := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1}
	if err := f.signed(t, PathAck, plain, &queuev1.AckResponse{}, f.caller, 7); err == nil {
		t.Fatal("an ack after a dead-letter must be refused")
	}
}
