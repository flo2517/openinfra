package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// A captured consumer call whose account header is changed to another account is refused, even when that other
// account has a valid key in force of its own: the signature was made by the lease's consumer's key, so it does
// not verify under the other account's key, and the lease check would refuse the other account anyway.
func TestSwappedAccountHeaderIsRefusedEvenWithAValidKey(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	hash := entryHashOf(t, e)
	msg := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: hash}
	body, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	copy(other[:], otherPub)
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) { return a, nil }

	nonce := [callerauth.NonceLen]byte{7, 3}
	req, err := callerauth.Sign(f.caller, f.genesis, f.provider, PathAck, 7, nonce, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Account = other
	var resp queuev1.AckResponse
	wantCode(t, f.send(t, PathAck, req, body, &resp), codes.PermissionDenied, "swapped account header")

	// The unchanged request, signed by the consumer's own key, still passes.
	nonce2 := [callerauth.NonceLen]byte{7, 4}
	good, err := callerauth.Sign(f.caller, f.genesis, f.provider, PathAck, 7, nonce2, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.send(t, PathAck, good, body, &resp); err != nil {
		t.Fatalf("the unchanged request must pass: %v", err)
	}
}

// The lease is checked before the key in force is read: a call on a lease the caller does not hold is refused as
// a lease refusal even when the key cannot be read, so an unreadable key is never the first thing a stranger sees.
func TestLeaseIsCheckedBeforeTheKeyInForce(t *testing.T) {
	f := newFixture(t)
	e := f.appendOK(t, 1, [32]byte{}, []byte("ciphertext-1"))
	hash := entryHashOf(t, e)
	msg := &queuev1.AckRequest{QueueId: f.queueID, ProducerKey: e.ProducerKey[:], Sequence: 1, EntryHash: hash}
	f.node.cfg.AccountKey = func([32]byte) ([32]byte, error) { return [32]byte{}, errors.New("chain unreadable") }
	var resp queuev1.AckResponse
	// Lease 9 is not this caller's: the refusal is the lease's, not the unreadable key's.
	wantCode(t, f.signed(t, PathAck, msg, &resp, f.caller, 9), codes.PermissionDenied, "a stranger's lease")
}

// An append on the owner's lease is accepted from another account with a valid key, because the append needs
// only a lease of the queue's owner and a listed producer. The account is not passed into the store, and the record keeps the producer's own
// signature, not the caller's account. This pins that behaviour, so a later change must make a choice on purpose.
func TestAppendDoesNotPassTheAccountOn(t *testing.T) {
	f := newFixture(t)
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	copy(other[:], otherPub)
	f.node.cfg.AccountKey = func(a [32]byte) ([32]byte, error) { return a, nil }
	req, e := f.appendReq(t, 1, [32]byte{}, []byte("ciphertext-1"))
	body, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	nonce := [callerauth.NonceLen]byte{7, 9}
	signed, err := callerauth.Sign(otherPriv, f.genesis, f.provider, PathAppend, 7, nonce, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
	if err != nil {
		t.Fatal(err)
	}
	if signed.Account != other {
		t.Fatal("the signing account must be the other key")
	}
	// The lease 7 belongs to f.account, not to the other account: the append still goes through, as QG218 records.
	if err := f.send(t, PathAppend, signed, body, &queuev1.AppendResponse{}); err != nil {
		t.Fatalf("an append on the owner's lease is accepted from any valid account: %v", err)
	}
	st, err := f.store.Get(f.queueID, e.ProducerKey, 1)
	if err != nil {
		t.Fatalf("the entry must be stored: %v", err)
	}
	if string(st.Entry.ProducerKey[:]) != string(e.ProducerKey[:]) {
		t.Fatal("the stored producer is the entry's own, not the caller's account")
	}
}
