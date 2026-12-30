package queuenode

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
)

// settledReq asks a replica about a range, as a provider of the set with its certificate.
func (f *fixture) settledReq(from uint64, count uint32, challenge [32]byte, set [][]byte, hashes ...[]byte) *queuev1.SettledStateRequest {
	return &queuev1.SettledStateRequest{QueueId: f.queueID, ProducerKey: producerShort(f), FromSequence: from,
		Count: count, Challenge: challenge[:], ReplicaSet: set, ReplicaCertificate: f.repairCert, EntryHashes: hashes}
}

// The answer shows, for each sequence, the hash held and each listed consumer's state; it is signed by the
// node key over the consumers and lines, and an acked entry shows acked.
func TestSettledStateShowsEachConsumersState(t *testing.T) {
	f, set, es := repairFixture(t) // sequences 1 to 3 are stored
	var challenge [32]byte
	e := es[0]
	hash := entryHashOf(t, e)
	var ackResp queuev1.AckResponse
	if err := f.signed(t, PathAck, &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1,
		EntryHash: hash}, &ackResp, f.caller, 7); err != nil {
		t.Fatalf("ack: %v", err)
	}
	var resp queuev1.SettledStateResponse
	if err := f.signed(t, PathSettledState, f.settledReq(1, 4, challenge, set), &resp, f.repairKey, 7); err != nil {
		t.Fatalf("SettledState: %v", err)
	}
	if len(resp.Entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(resp.Entries))
	}
	if !resp.Entries[0].Held || !bytes.Equal(resp.Entries[0].EntryHash, hash) {
		t.Fatalf("sequence 1: held=%v hash mismatch", resp.Entries[0].Held)
	}
	if got := resp.Entries[0].Consumers[0].State; got != uint32(queuestore.SettledAcked) {
		t.Fatalf("sequence 1 consumer state %d, want acked", got)
	}
	if resp.Entries[3].Held {
		t.Fatal("sequence 4 was never stored: it must not be held")
	}

	// The signature verifies under the node key, over the consumers and lines the answer carries.
	var provider [32]byte
	copy(provider[:], resp.Provider)
	consumers := queuestore.SortConsumers([][32]byte{f.account})
	var lines []queuestore.SettledLine
	for _, en := range resp.Entries {
		l := queuestore.SettledLine{Sequence: en.Sequence, Held: en.Held, States: make([]byte, len(en.Consumers))}
		if en.Held {
			copy(l.Hash[:], en.EntryHash)
		}
		for j, c := range en.Consumers {
			l.States[j] = byte(c.State)
		}
		lines = append(lines, l)
	}
	var firstKey [32]byte
	copy(firstKey[:], resp.ReplicaKey)
	var pk [32]byte
	copy(pk[:], producerShort(f))
	msg := queuestore.SettledMessage(f.genesis, provider, f.queueID, pk, challenge, resp.Height, resp.FirstRetained, consumers, lines)
	if !ed25519.Verify(ed25519.PublicKey(firstKey[:]), msg, resp.Signature) {
		t.Fatal("the settled-state signature does not verify under the node key")
	}
}

// A question with a bad count is refused; a stranger is refused before anything is read.
func TestSettledStateRefusesBadCounts(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	var resp queuev1.SettledStateResponse
	wantCode(t, f.signed(t, PathSettledState, f.settledReq(1, 0, challenge, set), &resp, f.repairKey, 7), codes.InvalidArgument, "count 0")
	wantCode(t, f.signed(t, PathSettledState, f.settledReq(1, 65, challenge, set), &resp, f.repairKey, 7), codes.InvalidArgument, "count 65")
	wantCode(t, f.signed(t, PathSettledState, f.settledReq(0, 1, challenge, set), &resp, f.repairKey, 7), codes.InvalidArgument, "from 0")
}

// A replica that cannot sign answers an error, never an empty statement that could count as settled.
func TestSettledStateIsAnErrorWhenTheReplicaCannotSign(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	f.node.cfg.Signer = nil
	var resp queuev1.SettledStateResponse
	wantCode(t, f.signed(t, PathSettledState, f.settledReq(1, 1, challenge, set), &resp, f.repairKey, 7), codes.Unavailable, "no signer")
	if len(resp.Entries) != 0 || len(resp.Signature) != 0 {
		t.Fatal("an unsigned replica said something")
	}
}
