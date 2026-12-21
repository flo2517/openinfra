package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// fakeNode stands in for the queue node's Append: it stores each sequence once,
// answers already_stored for the same bytes, and refuses different bytes for a
// stored sequence (a fork).
type fakeNode struct {
	stored        map[uint64][]byte
	calls         [][]byte
	dropBefore    int  // fail this many calls before the node sees them
	loseAfterSave bool // store, then lose the reply once
}

func newFakeNode() *fakeNode { return &fakeNode{stored: map[uint64][]byte{}} }

func (n *fakeNode) transport(_ context.Context, req *queuev1.AppendRequest) (string, error) {
	raw, err := proto.Marshal(req)
	if err != nil {
		return "", err
	}
	n.calls = append(n.calls, raw)
	if n.dropBefore > 0 {
		n.dropBefore--
		return "", errors.New("connection lost before the node saw the request")
	}
	if prev, ok := n.stored[req.Sequence]; ok {
		if bytes.Equal(prev, raw) {
			return "already_stored", nil
		}
		return "", errors.New("fork: sequence already holds different bytes")
	}
	n.stored[req.Sequence] = raw
	if n.loseAfterSave {
		n.loseAfterSave = false
		return "", errors.New("reply lost after the node stored the entry")
	}
	return "stored", nil
}

// sealerFor seals text to a fresh consumer key, as the command does.
func sealerFor(t *testing.T, queueID []byte, text string) sealFunc {
	t.Helper()
	pk, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return func(producer [32]byte, sequence uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, queueID, producer, sequence, []byte(text))
	}
}

func newProducer(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	ck, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	return ck
}

func statePathIn(t *testing.T) string {
	return filepath.Join(t.TempDir(), "tenant.key.queue-test.state")
}

// verifyStored checks what the node would: the composite signature over the
// core bytes, under the key whose short id is the producer key.
func verifyStored(t *testing.T, raw []byte) queueentry.Entry {
	t.Helper()
	var req queuev1.AppendRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	if compositesig.ShortID(req.CompositePublicKey) != [32]byte(req.ProducerKey) {
		t.Fatal("producer key is not the short id of the composite public key")
	}
	e := queueentry.Entry{
		QueueID: req.QueueId, ProducerKey: [32]byte(req.ProducerKey), Sequence: req.Sequence,
		PrevEntryHash: [32]byte(req.PrevEntryHash), Group: req.Group, PayloadHash: [32]byte(req.PayloadHash),
		CiphertextHash: [32]byte(req.CiphertextHash), Deadline: req.Deadline,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := compositesig.Verify(req.CompositePublicKey, queueProducerContext, core, req.ProducerSignature); err != nil {
		t.Fatalf("stored entry %d does not verify: %v", req.Sequence, err)
	}
	ct := sha256.Sum256(req.Ciphertext)
	if ct != [32]byte(req.CiphertextHash) {
		t.Fatal("ciphertext hash does not match the ciphertext")
	}
	return e
}

func TestSendChainsAndVerifies(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	st := statePathIn(t)
	queueID := []byte("orders-id")
	var prev [32]byte
	for i, msg := range []string{"one", "two"} {
		seq, result, err := sendEntry(context.Background(), st, ck, queueID, nil, 500, sealerFor(t, queueID, msg), node.transport)
		if err != nil || result != "stored" {
			t.Fatalf("send %d: %v %q", i, err, result)
		}
		if seq != uint64(i+1) {
			t.Fatalf("sequence = %d, want %d", seq, i+1)
		}
		e := verifyStored(t, node.stored[seq])
		if e.PrevEntryHash != prev {
			t.Fatalf("entry %d does not chain to the one before", seq)
		}
		prev, _ = queueentry.EntryHash(e)
	}
}

// A crash before the request leaves: the next run resends the same bytes.
func TestCrashBeforeSendResendsSameBytes(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	node.dropBefore = 1
	st := statePathIn(t)
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport); err == nil {
		t.Fatal("the first attempt must fail")
	}
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport); err != nil {
		t.Fatal(err)
	}
	if len(node.calls) != 2 || !bytes.Equal(node.calls[0], node.calls[1]) {
		t.Fatal("the retry must send the same signed bytes")
	}
	if len(node.stored) != 1 {
		t.Fatalf("node stored %d entries, want 1", len(node.stored))
	}
}

// A crash after the node stored the entry but before the reply reached the
// tenant: the retry gets already_stored, and the chain advances once.
func TestCrashAfterStoreResendsAndAdvancesOnce(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	node.loseAfterSave = true
	st := statePathIn(t)
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport); err == nil {
		t.Fatal("the lost reply must surface as an error")
	}
	seq, result, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport)
	if err != nil {
		t.Fatal(err)
	}
	if result != "already_stored" || seq != 1 {
		t.Fatalf("retry = (%d, %q), want (1, already_stored)", seq, result)
	}
	if !bytes.Equal(node.calls[0], node.calls[1]) {
		t.Fatal("the retry must resend the same signed bytes")
	}
	// The next message is sequence 2, not 1 again.
	seq, result, err = sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "b"), node.transport)
	if err != nil || seq != 2 || result != "stored" {
		t.Fatalf("next = (%d, %q, %v)", seq, result, err)
	}
}

// The node stored the entry, and the local state could not be written: the
// state stays pending and a retry finishes it without a new signature.
func TestStateWriteFailureAfterStoreIsRecoverable(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	st := statePathIn(t)
	saves := 0
	stateSaveHook = func() error {
		saves++
		if saves == 2 { // the write that would advance the chain
			return errors.New("disk full")
		}
		return nil
	}
	defer func() { stateSaveHook = nil }()
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport); err == nil {
		t.Fatal("the failed state write must surface")
	}
	seq, result, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport)
	if err != nil || seq != 1 || result != "already_stored" {
		t.Fatalf("recovery = (%d, %q, %v)", seq, result, err)
	}
	if len(node.stored) != 1 {
		t.Fatalf("node stored %d entries, want 1", len(node.stored))
	}
}

// While an entry is pending, the chain is not sealed again: the retry reuses the
// stored bytes, so one sequence never gets two seals.
func TestPendingRetryDoesNotSealAgain(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	node.dropBefore = 1
	st := statePathIn(t)
	seals := 0
	pk, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	seal := func(producer [32]byte, sequence uint64) ([]byte, [32]byte, error) {
		seals++
		return queuepayload.Seal(pk, []byte("q"), producer, sequence, []byte("a"))
	}
	_, _, _ = sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, seal, node.transport)
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, seal, node.transport); err != nil {
		t.Fatal(err)
	}
	if seals != 1 {
		t.Fatalf("sealed %d times, want 1", seals)
	}
	if !bytes.Equal(node.calls[0], node.calls[1]) {
		t.Fatal("the retry must resend the same bytes")
	}
}

func TestCorruptStateRefusedNotReset(t *testing.T) {
	st := statePathIn(t)
	if err := os.WriteFile(st, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	ck := newProducer(t)
	node := newFakeNode()
	_, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport)
	if err == nil || !strings.Contains(err.Error(), "refusing to reset") {
		t.Fatalf("want refusal, got %v", err)
	}
	if len(node.calls) != 0 {
		t.Fatal("nothing may be sent from a corrupt state")
	}
}

// Another writer holds the same sequence with other bytes: the send stays
// pending and the chain does not advance.
func TestForkStaysPending(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	node.stored[1] = []byte("another writer's entry")
	st := statePathIn(t)
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, sealerFor(t, []byte("q"), "a"), node.transport); err == nil {
		t.Fatal("a fork must surface")
	}
	loaded, err := loadProducerState(st)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Sequence != 0 || loaded.Pending == nil {
		t.Fatalf("state = %+v, want pending and not advanced", loaded)
	}
}
