package queuenode

import (
	"errors"
	"testing"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
)

// The signature of a consumer's call is checked under the key in force for its account, not under the account
// bytes alone. After a rotation the old key must not sign for the account, and an unreadable key is a
// refusal, never a check against the account bytes.
func TestConsumerCallIsCheckedUnderTheKeyInForce(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	hash := entryHashOf(t, e)
	good := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: hash}

	// The account's key in force is another key: the call signed by the old key is refused.
	f.node.cfg.AccountKey = func([32]byte) ([32]byte, error) { return [32]byte{9}, nil }
	var resp queuev1.AckResponse
	wantCode(t, f.signed(t, PathAck, good, &resp, f.caller, 7), codes.PermissionDenied, "call under a retired key")

	// The key cannot be read: refused as unavailable, not checked under the account bytes. The answer above is kept
	// for readCacheTTL, so the clock moves past it first.
	f.now = f.now.Add(readCacheTTL)
	f.node.cfg.AccountKey = func([32]byte) ([32]byte, error) { return [32]byte{}, errors.New("chain unreadable") }
	wantCode(t, f.signed(t, PathAck, good, &resp, f.caller, 7), codes.Unavailable, "unreadable key")

	// The key in force is the account's own key: the call goes through.
	f.now = f.now.Add(readCacheTTL)
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) { return a, nil }
	if err := f.signed(t, PathAck, good, &resp, f.caller, 7); err != nil {
		t.Fatalf("a call under the key in force must pass: %v", err)
	}
}
