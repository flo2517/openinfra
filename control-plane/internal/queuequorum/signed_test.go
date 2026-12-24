package queuequorum

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc"
)

// fakeQueueClient answers Append as a queue node would: a signed durable, caught-up
// confirmation for the entry, an unsigned one, or an error.
type fakeQueueClient struct {
	queuev1.QueueServiceClient // unused methods panic if called
	priv                       ed25519.PrivateKey
	genesis                    [32]byte
	mode                       string // "sign", "unsigned", "error", "sign-other-provider"
	provider                   [32]byte
	calls                      int
}

func (f *fakeQueueClient) Append(_ context.Context, in *queuev1.AppendRequest, _ ...grpc.CallOption) (*queuev1.AppendResponse, error) {
	f.calls++
	if f.mode == "error" {
		return nil, errors.New("node unreachable")
	}
	e := queueentry.Entry{QueueID: in.QueueId, Sequence: in.Sequence, Group: in.Group,
		PayloadHash: [32]byte(in.PayloadHash), CiphertextHash: [32]byte(in.CiphertextHash),
		Deadline: in.Deadline, ProducerKey: [32]byte(in.ProducerKey), PrevEntryHash: [32]byte(in.PrevEntryHash)}
	h, err := queueentry.EntryHash(e)
	if err != nil {
		return nil, err
	}
	if f.mode == "unsigned" {
		return &queuev1.AppendResponse{Result: "stored"}, nil
	}
	signFor := f.provider
	if f.mode == "sign-other-provider" {
		signFor[0] ^= 0xff
	}
	msg := queuestore.ConfirmMessage(f.genesis, signFor, h, in.Sequence, queuestore.StatusConfirmed)
	return &queuev1.AppendResponse{Result: "stored", Status: uint32(queuestore.StatusConfirmed),
		Signature: ed25519.Sign(f.priv, msg)}, nil
}

type signedFixture struct {
	genesis  [32]byte
	entry    queueentry.Entry
	sig, ct  []byte
	replicas []SignedReplica
	clients  []*fakeQueueClient
}

func newSignedFixture(t *testing.T, n int) *signedFixture {
	t.Helper()
	f := &signedFixture{genesis: [32]byte{1}}
	f.ct = []byte("sealed payload")
	f.entry = queueentry.Entry{QueueID: []byte("q"), ProducerKey: [32]byte{7}, Sequence: 1,
		Group: []byte("g"), PayloadHash: [32]byte{9}, CiphertextHash: sha256.Sum256(f.ct), Deadline: 500}
	f.sig = []byte("producer signature")
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		var key, provider [32]byte
		copy(key[:], pub)
		provider[0] = byte(10 + i)
		c := &fakeQueueClient{priv: priv, genesis: f.genesis, mode: "sign", provider: provider}
		f.clients = append(f.clients, c)
		f.replicas = append(f.replicas, SignedReplica{Name: string(rune('a' + i)), Client: c, Key: key, Provider: provider})
	}
	return f
}

func TestSignedAppendConfirmsWithWSignedReplies(t *testing.T) {
	f := newSignedFixture(t, 3)
	p, err := NewSignedProducer(true, f.genesis, f.replicas, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Append(context.Background(), f.entry, f.sig, f.ct); err != nil {
		t.Fatalf("three signed durable replies must confirm W=3: %v", err)
	}
}

func TestSignedAppendRefusesBelowWAndCountsNoUnsignedReply(t *testing.T) {
	f := newSignedFixture(t, 3)
	f.clients[2].mode = "unsigned"
	p, _ := NewSignedProducer(true, f.genesis, f.replicas, 3)
	if err := p.Append(context.Background(), f.entry, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("an unsigned reply must not vote; W=3 with two votes is refused: %v", err)
	}
	p2, _ := NewSignedProducer(true, f.genesis, f.replicas, 2)
	if err := p2.Append(context.Background(), f.entry, f.sig, f.ct); err != nil {
		t.Fatalf("two signed replies must confirm W=2: %v", err)
	}
}

func TestSignedAppendTransportErrorIsNoVote(t *testing.T) {
	f := newSignedFixture(t, 3)
	f.clients[0].mode = "error"
	p, _ := NewSignedProducer(true, f.genesis, f.replicas, 3)
	if err := p.Append(context.Background(), f.entry, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("a failed call must not count as a vote: %v", err)
	}
}

func TestSignedAppendRefusesAReplyForAnotherProvider(t *testing.T) {
	f := newSignedFixture(t, 3)
	f.clients[1].mode = "sign-other-provider"
	p, _ := NewSignedProducer(true, f.genesis, f.replicas, 3)
	if err := p.Append(context.Background(), f.entry, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("a signature made for another provider must not vote: %v", err)
	}
}

func TestSignedAppendRefusesMismatchedCiphertextBeforeSending(t *testing.T) {
	f := newSignedFixture(t, 3)
	p, _ := NewSignedProducer(true, f.genesis, f.replicas, 3)
	if err := p.Append(context.Background(), f.entry, f.sig, []byte("another")); err == nil {
		t.Fatal("a ciphertext that does not match the entry must be refused")
	}
	for _, c := range f.clients {
		if c.calls != 0 {
			t.Fatal("nothing may be sent when the ciphertext does not match")
		}
	}
}

func TestSignedProducerIsOffByDefault(t *testing.T) {
	f := newSignedFixture(t, 3)
	if _, err := NewSignedProducer(false, f.genesis, f.replicas, 3); !errors.Is(err, ErrSignedDisabled) {
		t.Fatalf("the signed fan-out must be off unless enabled: %v", err)
	}
}
