package queuequorum

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeQueueClient answers Append as a queue node would.
type fakeQueueClient struct {
	queuev1.QueueServiceClient
	priv     ed25519.PrivateKey
	genesis  [32]byte
	mode     string // "sign", "unsigned", "error", "sign-other-provider", "forked", "hang"
	provider [32]byte
	hang     chan struct{}
	calls    int
}

func (f *fakeQueueClient) Append(ctx context.Context, in *queuev1.AppendRequest, _ ...grpc.CallOption) (*queuev1.AppendResponse, error) {
	f.calls++
	switch f.mode {
	case "error":
		return nil, errors.New("node unreachable")
	case "forked":
		return nil, status.Error(codes.AlreadyExists, "a different entry exists at this sequence")
	case "hang":
		select {
		case <-f.hang:
		case <-ctx.Done():
		}
		return nil, errors.New("hung")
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
	pins     *Pins
	dir      string
}

func newSignedFixture(t *testing.T) *signedFixture {
	t.Helper()
	f := &signedFixture{genesis: [32]byte{1}, dir: t.TempDir(), ct: []byte("sealed payload")}
	f.entry = queueentry.Entry{QueueID: []byte("q"), ProducerKey: [32]byte{7}, Sequence: 1,
		Group: []byte("g"), PayloadHash: [32]byte{9}, CiphertextHash: sha256.Sum256(f.ct), Deadline: 500}
	f.sig = []byte("producer signature")
	for i := 0; i < SignedReplicas; i++ {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		var key, provider [32]byte
		copy(key[:], pub)
		provider[0] = byte(10 + i)
		c := &fakeQueueClient{priv: priv, genesis: f.genesis, mode: "sign", provider: provider, hang: make(chan struct{})}
		f.clients = append(f.clients, c)
		f.replicas = append(f.replicas, SignedReplica{Name: string(rune('a' + i)), Client: c, Key: key, Provider: provider,
			NotAfter: uint64(time.Now().Add(24 * time.Hour).Unix())})
	}
	pins, err := OpenPins(f.dir, false)
	if err != nil {
		t.Fatal(err)
	}
	f.pins = pins
	t.Cleanup(func() {
		for _, c := range f.clients {
			close(c.hang)
		}
	})
	return f
}

func (f *signedFixture) producer(t *testing.T, enabled bool) (*SignedProducer, error) {
	t.Helper()
	return NewSignedProducer(enabled, f.genesis, 1, f.replicas, SignedW, f.pins)
}

func TestSignedAppendConfirmsWithWSignedReplies(t *testing.T) {
	f := newSignedFixture(t)
	p, err := f.producer(t, true)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Append(context.Background(), f.entry, f.sig, f.ct)
	if err != nil {
		t.Fatalf("three signed durable replies must confirm W=3: %v", err)
	}
	if len(res.Acked) < SignedW {
		t.Fatalf("the result must name the acknowledgements: %+v", res)
	}
}

func TestSignedAppendRefusesBelowWAndNamesTheFailures(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[0].mode = "unsigned"
	f.clients[1].mode = "error"
	f.clients[2].mode = "forked"
	p, _ := f.producer(t, true)
	_, err := p.Append(context.Background(), f.entry, f.sig, f.ct)
	if !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("two votes cannot meet W=3: %v", err)
	}
	for _, want := range []string{"b: node unreachable", "forked [c]", "need 3 valid signed confirmations"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the error must name the failures (%q): %v", want, err)
		}
	}
}

func TestSignedAppendReturnsAtWWithoutWaitingForAHungReplica(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "hang" // one provider accepts the call and never answers (QG52)
	p, _ := f.producer(t, true)
	done := make(chan error, 1)
	go func() {
		_, err := p.Append(context.Background(), f.entry, f.sig, f.ct)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("W other replies must confirm without the hung one: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the append waited for the hung replica (QG52)")
	}
}

func TestSignedAppendTransportErrorAndWrongProviderAreNoVotes(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[0].mode = "error"
	f.clients[1].mode = "sign-other-provider"
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.sig, f.ct); err != nil {
		t.Fatalf("three honest replicas of five must still confirm W=3: %v", err)
	}
	f.clients[2].mode = "error"
	p2, _ := f.producer(t, true)
	if _, err := p2.Append(context.Background(), f.entry, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("with only two honest replicas W=3 is refused: %v", err)
	}
}

func TestSignedAppendRefusesMismatchedCiphertextBeforeSending(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.sig, []byte("another")); err == nil {
		t.Fatal("a ciphertext that does not match the entry must be refused")
	}
	for _, c := range f.clients {
		if c.calls != 0 {
			t.Fatal("nothing may be sent when the ciphertext does not match")
		}
	}
}

func TestSignedProducerIsOffByDefaultAndNeedsItsPins(t *testing.T) {
	f := newSignedFixture(t)
	if _, err := f.producer(t, false); !errors.Is(err, ErrSignedDisabled) {
		t.Fatalf("the signed fan-out must be off unless enabled: %v", err)
	}
	if _, err := NewSignedProducer(true, f.genesis, 1, f.replicas, SignedW, nil); err == nil {
		t.Fatal("enabled without pins must be refused (QG37)")
	}
}

func TestSignedProducerRefusesOtherProfilesAndThinSets(t *testing.T) {
	f := newSignedFixture(t)
	if _, err := NewSignedProducer(true, f.genesis, 1, f.replicas[:3], 3, f.pins); err == nil {
		t.Fatal("R=3 is not the ADR-084 profile (QG53)")
	}
	if _, err := NewSignedProducer(true, f.genesis, 1, f.replicas, 1, f.pins); err == nil {
		t.Fatal("W=1 is not the ADR-084 profile (QG53)")
	}
	same := append([]SignedReplica(nil), f.replicas...)
	for i := range same {
		same[i].Provider = [32]byte{1}
	}
	if _, err := NewSignedProducer(true, f.genesis, 1, same, SignedW, f.pins); err == nil {
		t.Fatal("a set with one provider can never confirm W=3 (QG54)")
	}
}

func TestSignedReplicaPastItsCertificateEndDoesNotVote(t *testing.T) {
	f := newSignedFixture(t)
	for i := 0; i < 3; i++ {
		f.replicas[i].NotAfter = uint64(time.Now().Add(-time.Hour).Unix())
	}
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("three replicas past their certificate end cannot confirm W=3: %v", err)
	}
}
