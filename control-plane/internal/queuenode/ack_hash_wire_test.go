package queuenode

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QA3b, over the wire: every ack carries the entry hash, checked against the
// stored entry. An older client that sends none is refused clearly. No lease
// is needed, and a wrong hash does not block a retry with the right one.
func TestAckNeedsTheHashOverTheWire(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	hash := entryHashOf(t, e)

	// An older client sends no hash: refused, and the message says why.
	old := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1}
	err := f.signed(t, PathAck, old, &queuev1.AckResponse{}, f.caller, 7)
	wantCode(t, err, codes.InvalidArgument, "ack without a hash")
	if !strings.Contains(err.Error(), "entry_hash") {
		t.Fatalf("the refusal must name the missing field, got %v", err)
	}

	// A wrong hash (a diverged replica, or a faulty client) is refused.
	forged := append([]byte(nil), hash...)
	forged[0] ^= 0xff
	bad := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: forged}
	wantCode(t, f.signed(t, PathAck, bad, &queuev1.AckResponse{}, f.caller, 7), codes.NotFound, "ack with a wrong hash")

	// No receive was made, so there is no lease. The right hash still acks,
	// and the refusal above did not poison a retry.
	good := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: hash}
	var resp queuev1.AckResponse
	if err := f.signed(t, PathAck, good, &resp, f.caller, 7); err != nil {
		t.Fatalf("retry with the right hash must ack without a lease: %v", err)
	}
	if resp.Result != "acked" {
		t.Fatalf("result = %q, want acked", resp.Result)
	}
	// A repeat is idempotent.
	if err := signedOnce(t, f, PathAck, good, &queuev1.AckResponse{}, 7, 1000); err != nil {
		t.Fatalf("a repeated ack is idempotent: %v", err)
	}
}
