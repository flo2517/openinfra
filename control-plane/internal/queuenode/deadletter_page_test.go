package queuenode

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// signedOnce is f.signed with a nonce of its own, so a test can send many
// requests on one lease without tripping the replay check.
func signedOnce(t *testing.T, f *fixture, path string, msg proto.Message, resp proto.Message, lease uint64, n uint32) error {
	t.Helper()
	body, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [callerauth.NonceLen]byte{byte(lease), byte(n), byte(n >> 8), byte(n >> 16), 2}
	req, err := callerauth.Sign(f.caller, f.genesis, f.provider, path, lease, nonce, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	return f.send(t, path, req, body, resp)
}

// QD1: the dead letters of one consumer can total more than the 4 MiB gRPC
// message limit. Each page is under that limit, and paging returns every
// dead letter once, in order.
func TestDeadLetterReadPagesPastFourMiB(t *testing.T) {
	f := newFixture(t)
	// The page must run past 4 MiB: the fixture's policy states 16 MiB.
	pk := f.producer.ShortID()
	var calls uint32
	nextNonce := func() uint32 { calls++; return calls }
	const n = 80
	var prev [32]byte
	hashes := make([][32]byte, 0, n)
	for seq := uint64(1); seq <= n; seq++ {
		ct := bytes.Repeat([]byte{0xAB}, 64<<10)
		ct[0] = byte(seq)
		e := f.appendOK(t, seq, prev, ct)
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
		prev = h
	}
	for i := range hashes {
		seq := uint64(i + 1)
		rr := &queuev1.ReceiveRequest{QueueId: f.queueID, ProducerKey: pk[:], VisibilityBlocks: 10, MaxReceives: 5}
		var got queuev1.ReceiveResponse
		if err := signedOnce(t, f, PathReceive, rr, &got, 7, nextNonce()); err != nil {
			t.Fatalf("receive %d: %v", seq, err)
		}
		if got.Sequence != seq {
			t.Fatalf("receive returned %d, want %d", got.Sequence, seq)
		}
		ar := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: pk[:], Sequence: seq, DeadLetter: true, EntryHash: hashes[i][:]}
		if err := signedOnce(t, f, PathAck, ar, &queuev1.AckResponse{}, 7, nextNonce()); err != nil {
			t.Fatalf("dead-letter %d: %v", seq, err)
		}
	}

	var seen []uint64
	var after uint64
	pages := 0
	for {
		dr := &queuev1.DeadLetterReadRequest{QueueId: f.queueID, ProducerKey: pk[:], AfterSequence: after}
		var page queuev1.DeadLetterReadResponse
		if err := signedOnce(t, f, PathDeadLetterRead, dr, &page, 7, nextNonce()); err != nil {
			t.Fatalf("dead-letter read page %d: %v", pages+1, err)
		}
		if size := proto.Size(&page); size >= 4<<20 {
			t.Fatalf("page %d is %d bytes, over the 4 MiB limit", pages+1, size)
		}
		pages++
		for _, e := range page.Entries {
			seen = append(seen, e.Sequence)
		}
		if !page.More {
			break
		}
		if page.NextAfter <= after {
			t.Fatalf("page %d did not advance past %d", pages, after)
		}
		after = page.NextAfter
	}
	if pages < 2 {
		t.Fatalf("5 MiB of dead letters must need more than one page, got %d", pages)
	}
	if len(seen) != n {
		t.Fatalf("paging returned %d dead letters, want %d", len(seen), n)
	}
	for i, seq := range seen {
		if seq != uint64(i+1) {
			t.Fatalf("paging out of order at %d: got %d", i, seq)
		}
	}
}
