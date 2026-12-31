package queuequorum

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeQueueClient answers Append as a queue node would.
type fakeQueueClient struct {
	queuev1.QueueServiceClient
	priv     ed25519.PrivateKey // the node key
	genesis  [32]byte
	mode     string // "sign", "unsigned", "error", "sign-other-provider", "forked", "hang"
	provider [32]byte
	hang     chan struct{}
	calls    atomic.Int32
	mu       sync.Mutex
	seen     []uint64 // the sequences of the calls, in the order they arrived
	tip      uint64   // mode "store": the highest sequence this replica holds
	down     bool     // every call fails while down
}

func (f *fakeQueueClient) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeQueueClient) setTip(tip uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tip = tip
}

func (f *fakeQueueClient) tipValue() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tip
}

// stored answers as a node that keeps a chain: the next sequence is stored, an entry it already
// holds is confirmed again, and a sequence past the next one is refused as a skip.
func (f *fakeQueueClient) stored(in *queuev1.AppendRequest) (*queuev1.AppendResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	result := "stored"
	switch {
	case in.Sequence <= f.tip:
		result = "already_stored"
	case in.Sequence == f.tip+1:
		f.tip = in.Sequence
	default:
		return nil, status.Error(codes.FailedPrecondition, "this replica is behind")
	}
	e := queueentry.Entry{QueueID: in.QueueId, Sequence: in.Sequence, Group: in.Group,
		PayloadHash: [32]byte(in.PayloadHash), CiphertextHash: [32]byte(in.CiphertextHash),
		Deadline: in.Deadline, ProducerKey: [32]byte(in.ProducerKey), PrevEntryHash: [32]byte(in.PrevEntryHash)}
	h, err := queueentry.EntryHash(e)
	if err != nil {
		return nil, err
	}
	msg := queuestore.ConfirmMessage(f.genesis, f.provider, h, in.Sequence, queuestore.StatusConfirmed)
	return &queuev1.AppendResponse{Result: result, Status: uint32(queuestore.StatusConfirmed),
		Signature: ed25519.Sign(f.priv, msg)}, nil
}

func (f *fakeQueueClient) arrivals() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.seen...)
}

func (f *fakeQueueClient) Append(ctx context.Context, in *queuev1.AppendRequest, _ ...grpc.CallOption) (*queuev1.AppendResponse, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.seen = append(f.seen, in.Sequence)
	mode, down := f.mode, f.down
	f.mu.Unlock()
	if down {
		return nil, errors.New("node down")
	}
	if mode == "store" {
		return f.stored(in)
	}
	switch mode {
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
	case "stuck":
		<-f.hang // ignores the caller's deadline: the call stays in flight (QG56)
		return nil, errors.New("stuck")
	case "slow":
		time.Sleep(300 * time.Millisecond) // answers, late, with a valid signature (QG75)
	}
	e := queueentry.Entry{QueueID: in.QueueId, Sequence: in.Sequence, Group: in.Group,
		PayloadHash: [32]byte(in.PayloadHash), CiphertextHash: [32]byte(in.CiphertextHash),
		Deadline: in.Deadline, ProducerKey: [32]byte(in.ProducerKey), PrevEntryHash: [32]byte(in.PrevEntryHash)}
	h, err := queueentry.EntryHash(e)
	if err != nil {
		return nil, err
	}
	if mode == "unsigned" {
		return &queuev1.AppendResponse{Result: "stored"}, nil
	}
	signFor := f.provider
	if mode == "sign-other-provider" {
		signFor[0] ^= 0xff
	}
	msg := queuestore.ConfirmMessage(f.genesis, signFor, h, in.Sequence, queuestore.StatusConfirmed)
	return &queuev1.AppendResponse{Result: "stored", Status: uint32(queuestore.StatusConfirmed),
		Signature: ed25519.Sign(f.priv, msg)}, nil
}

// fakeKeys is the finalized reader: an account signs for itself unless a present key is set. The
// record defaults to a registered queue with the fixture's commitment; height and blockTime model
// the head (QG59, QG63).
type fakeKeys struct {
	present   map[[32]byte][32]byte
	fail      map[[32]byte]bool
	height    uint64
	blockTime time.Time
	record    *queueregistry.Record
}

func (k *fakeKeys) Read(_ context.Context, accounts [][32]byte, _, _ [32]byte) (Snapshot, error) {
	out := map[[32]byte][32]byte{}
	for _, a := range accounts {
		if k.fail[a] {
			return Snapshot{}, errors.New("finalized read failed")
		}
		if v, ok := k.present[a]; ok {
			out[a] = v
		} else {
			out[a] = a
		}
	}
	bt := k.blockTime
	if bt.IsZero() {
		bt = time.Now()
	}
	rec := queueregistry.Record{Found: true, Commitment: fixtureCommitment, Version: 1}
	if k.record != nil {
		rec = *k.record
	}
	return Snapshot{Height: k.height, BlockTime: bt, Keys: out, Record: rec}, nil
}

var fixtureCommitment = [32]byte{42}

type signedFixture struct {
	genesis  [32]byte
	entry    queueentry.Entry
	sig, ct  []byte
	pub      []byte
	replicas []SignedReplica
	clients  []*fakeQueueClient
	accounts []ed25519.PrivateKey
	keys     *fakeKeys
	pins     *Pins
}

func newSignedFixture(t *testing.T) *signedFixture {
	t.Helper()
	f := &signedFixture{genesis: [32]byte{1}, ct: []byte("sealed payload"), keys: &fakeKeys{present: map[[32]byte][32]byte{}, fail: map[[32]byte]bool{}}}
	f.entry = queueentry.Entry{QueueID: []byte("q"), ProducerKey: [32]byte{7}, Sequence: 1,
		Group: []byte("g"), PayloadHash: [32]byte{9}, CiphertextHash: sha256.Sum256(f.ct), Deadline: 500}
	f.sig = []byte("producer signature")
	f.pub = []byte("producer composite public key")
	for i := 0; i < SignedReplicas; i++ {
		acctPub, acctPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		nodePub, nodePriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		var provider, nodeKey [32]byte
		copy(provider[:], acctPub)
		copy(nodeKey[:], nodePub)
		c := &fakeQueueClient{priv: nodePriv, genesis: f.genesis, mode: "sign", provider: provider, hang: make(chan struct{})}
		f.clients = append(f.clients, c)
		f.accounts = append(f.accounts, acctPriv)
		f.replicas = append(f.replicas, SignedReplica{Name: string(rune('a' + i)), Client: c, Key: nodeKey, Provider: provider,
			Cert: f.issue(acctPriv, provider, nodeKey, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))})
	}
	pins, err := OpenPins(t.TempDir(), f.genesis, []byte("q"), 1, false)
	pins.AllowNewVersion()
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

// issue signs a certificate for nodeKey under the provider's account key (the present key).
func (f *signedFixture) issue(acct ed25519.PrivateKey, provider, nodeKey [32]byte, from, until time.Time) queuereplica.Certificate {
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: provider, NodeKey: nodeKey,
		Purpose: queuereplica.Purpose, IssuedAt: uint64(from.Unix()), NotAfter: uint64(until.Unix())}
	copy(c.Signature[:], ed25519.Sign(acct, queuereplica.Message(c)))
	return c
}

func (f *signedFixture) producer(t *testing.T, enabled bool) (*SignedProducer, error) {
	t.Helper()
	return NewSignedProducer(enabled, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas, SignedW, f.pins, f.keys)
}

func TestSignedAppendConfirmsWithWSignedReplies(t *testing.T) {
	f := newSignedFixture(t)
	p, err := f.producer(t, true)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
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
	_, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("two votes cannot meet W=3: %v", err)
	}
	for _, want := range []string{"b: node unreachable", "forked [c]", "valid signed confirmations, need 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the error must name the failures (%q): %v", want, err)
		}
	}
}

func TestSignedAppendReturnsAtWWithoutWaitingForAHungReplica(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "hang" // one provider accepts the call and never answers (QG52)
	p, _ := f.producer(t, true)
	done := make(chan SignedResult, 1)
	go func() {
		res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
		if err != nil {
			t.Errorf("W other replies must confirm without the hung one: %v", err)
		}
		done <- res
	}()
	select {
	case res := <-done:
		// QG75: the hung replica is still running, so it is pending, not a failed or silent one.
		hung := f.replicas[4].Name
		pendingHung := false
		for _, n := range res.Pending {
			if n == hung {
				pendingHung = true
			}
		}
		if !pendingHung || len(res.Acked) < 3 {
			t.Fatalf("the hung replica must be pending when the quorum returns: %+v", res)
		}
		if _, failed := res.Failed[f.replicas[4].Name]; failed {
			t.Fatalf("a replica still running must not be counted as failed: %+v", res)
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
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err != nil {
		t.Fatalf("three honest replicas of five must still confirm W=3: %v", err)
	}
	f.clients[2].mode = "error"
	p2, _ := f.producer(t, true)
	if _, err := p2.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("with only two honest replicas W=3 is refused: %v", err)
	}
}

func TestSignedAppendRefusesMismatchedCiphertextBeforeSending(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, []byte("another")); err == nil {
		t.Fatal("a ciphertext that does not match the entry must be refused")
	}
	for _, c := range f.clients {
		if c.calls.Load() != 0 {
			t.Fatal("nothing may be sent when the ciphertext does not match")
		}
	}
}

func TestSignedProducerIsOffByDefaultAndNeedsItsPinsAndKeys(t *testing.T) {
	f := newSignedFixture(t)
	if _, err := f.producer(t, false); !errors.Is(err, ErrSignedDisabled) {
		t.Fatalf("the signed fan-out must be off unless enabled: %v", err)
	}
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas, SignedW, nil, f.keys); err == nil {
		t.Fatal("enabled without pins must be refused (QG37)")
	}
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas, SignedW, f.pins, nil); err == nil {
		t.Fatal("enabled without a finalized key reader must be refused (QG27)")
	}
}

func TestSignedProducerRefusesOtherProfilesAndThinSets(t *testing.T) {
	f := newSignedFixture(t)
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas[:3], 3, f.pins, f.keys); err == nil {
		t.Fatal("R=3 is not the ADR-084 profile (QG53)")
	}
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas, 1, f.pins, f.keys); err == nil {
		t.Fatal("W=1 is not the ADR-084 profile (QG53)")
	}
	same := append([]SignedReplica(nil), f.replicas...)
	for i := range same {
		same[i].Provider = [32]byte{1}
		same[i].Cert.Provider = [32]byte{1}
	}
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, same, SignedW, f.pins, f.keys); err == nil {
		t.Fatal("a set with one provider can never confirm W=3 (QG54)")
	}
}

func TestSignedReplicaWhoseCertificateEndedDoesNotVote(t *testing.T) {
	f := newSignedFixture(t)
	for i := 0; i < 3; i++ {
		f.replicas[i].Cert = f.issue(f.accounts[i], f.replicas[i].Provider, f.replicas[i].Key,
			time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	}
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); !errors.Is(err, queuestore.ErrNoQuorum) {
		t.Fatalf("three replicas past their certificate end cannot confirm W=3: %v", err)
	}
}

func TestPresentKeyRotationStopsTheOldCertificateVoting(t *testing.T) {
	f := newSignedFixture(t)
	// Provider 0 rotated its present key on chain; its certificate was signed by the old one.
	var rotated [32]byte
	rotated[0] = 77
	f.keys.present[f.replicas[0].Provider] = rotated
	p, _ := f.producer(t, true)
	res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if err != nil {
		t.Fatalf("the three remaining honest replicas must still confirm W=3: %v (%+v)", err, res)
	}
	if _, ok := res.Failed["a"]; !ok {
		t.Fatal("a certificate under the old key must not vote after rotation (QG27)")
	}
	if len(res.Failed) != 1 {
		t.Fatalf("only the rotated provider may fail: %+v", res.Failed)
	}
}

func TestSignedAppendNamesOnlyVerifiedRepliesAsAcked(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[0].mode = "unsigned" // answers without a signature (QG57)
	p, _ := f.producer(t, true)
	res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if err != nil {
		t.Fatalf("four honest replicas must confirm: %v", err)
	}
	for _, n := range res.Acked {
		if n == "a" {
			t.Fatalf("an unsigned reply must not be named as acknowledged: %+v", res)
		}
	}
}

func TestSlowReplicaIsBehindInsteadOfOvertaken(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "stuck" // replica e never answers its first call
	p, _ := f.producer(t, true)
	p.Timeout = 200 * time.Millisecond
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err != nil {
		t.Fatalf("the first entry must confirm without e: %v", err)
	}
	second := f.entry
	second.Sequence = 2
	res, err := p.Append(context.Background(), second, f.pub, f.sig, f.ct)
	if err != nil {
		t.Fatalf("the second entry must confirm on a, b, c, d: %v", err)
	}
	_ = res
	// e must not receive the second entry while its first call is in flight. Its gap is
	// resent in order, but nothing past the gap is sent to it.
	time.Sleep(400 * time.Millisecond)
	for _, n := range f.clients[4].arrivals() {
		if n == 2 {
			t.Fatal("replica e was sent the second entry past its gap")
		}
	}
}

// A replica that answers late must still get the entries in the order they were sent: the next
// call starts only after the previous one has returned. Without the order, goroutines
// could start out of order and the replica would refuse the entry that overtook the one before.
func TestEntriesReachAReplicaInSendOrder(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "slow" // each call answers 300 ms late, so the next entry arrives while it runs
	p, _ := f.producer(t, true)
	p.Timeout = 5 * time.Second
	for seq := uint64(1); seq <= 5; seq++ {
		e := f.entry
		e.Sequence = seq
		if _, err := p.Append(context.Background(), e, f.pub, f.sig, f.ct); err != nil {
			t.Fatalf("entry %d must confirm on the other replicas: %v", seq, err)
		}
	}
	if !p.Drain(10 * time.Second) {
		t.Fatal("the late calls did not finish")
	}
	got := f.clients[4].arrivals()
	want := []uint64{1, 2, 3, 4, 5}
	if len(got) != len(want) {
		t.Fatalf("replica e received %v; want every entry in order %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("replica e received %v; want %v", got, want)
		}
	}
	if p.isBehind(f.replicas[4].Name) {
		t.Fatal("a replica that stored every entry in order must not be marked behind")
	}
}

// A replica that never answers must not delay the sender: Append returns at W each time, and the
// entries that follow the stuck call are not sent past it.
func TestABlockedReplicaDoesNotDelayTheSender(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "hang" // answers only when the caller's time limit ends the call
	p, _ := f.producer(t, true)
	p.Timeout = 300 * time.Millisecond
	for seq := uint64(1); seq <= 3; seq++ {
		e := f.entry
		e.Sequence = seq
		start := time.Now()
		if _, err := p.Append(context.Background(), e, f.pub, f.sig, f.ct); err != nil {
			t.Fatalf("entry %d must confirm on the other replicas: %v", seq, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("entry %d took %s with one replica blocked: the sender waited for it", seq, d)
		}
	}
	if !p.Drain(3 * time.Second) {
		t.Fatal("the blocked call did not end at its time limit")
	}
	for _, n := range f.clients[4].arrivals() {
		if n != 1 {
			t.Fatalf("replica e received entry %d past its gap; only the gap, entry 1, may be sent", n)
		}
	}
}

// An entry that gives up its wait releases its place: nothing stays pending on the replica, and
// the calls end at their own limits.
func TestAGivenUpWaitReleasesItsPlace(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "hang"
	p, _ := f.producer(t, true)
	p.Timeout = 200 * time.Millisecond
	for seq := uint64(1); seq <= 3; seq++ {
		e := f.entry
		e.Sequence = seq
		if _, err := p.Append(context.Background(), e, f.pub, f.sig, f.ct); err != nil {
			t.Fatalf("entry %d: %v", seq, err)
		}
	}
	if !p.Drain(3 * time.Second) {
		t.Fatal("a given-up wait kept the replica's place")
	}
	for _, n := range f.clients[4].arrivals() {
		if n != 1 {
			t.Fatalf("replica e received entry %d past its gap after a given-up wait", n)
		}
	}
}

func TestAnotherQueuesEntryIsRefusedBeforeAnySend(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	other := f.entry
	other.QueueID = []byte("another-queue")
	if _, err := p.Append(context.Background(), other, f.pub, f.sig, f.ct); err == nil {
		t.Fatal("an entry of another queue must be refused (QG58)")
	}
	for _, c := range f.clients {
		if c.calls.Load() != 0 {
			t.Fatal("nothing may be sent for another queue")
		}
	}
}

func TestFirstPinAboveSequenceOneNeedsTheExplicitNewVersion(t *testing.T) {
	f := newSignedFixture(t)
	pins, _ := OpenPins(t.TempDir(), f.genesis, []byte("q"), 1, false)
	p, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, f.replicas, SignedW, pins, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	later := f.entry
	later.Sequence = 2
	if _, err := p.Append(context.Background(), later, f.pub, f.sig, f.ct); err == nil {
		t.Fatal("a version with no pins must not take sequence 2 without the explicit act (QG58)")
	}
}

func TestAFrozenHeadRefusesToVote(t *testing.T) {
	f := newSignedFixture(t)
	clock := time.Now()
	f.keys.height = 7
	p, _ := f.producer(t, true)
	p.now = func() time.Time { return clock }
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err != nil {
		t.Fatalf("the first read sets the head: %v", err)
	}
	clock = clock.Add(StallLimit + time.Second)
	f.keys.blockTime = clock
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err == nil || !strings.Contains(err.Error(), "QG59") {
		t.Fatalf("a head frozen past the limit must refuse to vote: %v", err)
	}
}

func TestAMovingHeadKeepsVoting(t *testing.T) {
	f := newSignedFixture(t)
	clock := time.Now()
	p, _ := f.producer(t, true)
	p.now = func() time.Time { return clock }
	for i := uint64(1); i <= 3; i++ {
		f.keys.height = i
		f.keys.blockTime = clock
		clock = clock.Add(StallLimit)
		if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err != nil {
			t.Fatalf("a moving head must keep voting: %v", err)
		}
	}
}

func TestAKeyReadFailureSendsNothing(t *testing.T) {
	f := newSignedFixture(t)
	f.keys.fail[f.replicas[0].Provider] = true
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err == nil {
		t.Fatal("when the finalized keys cannot be read at one head, nothing is sent")
	}
	for _, c := range f.clients {
		if c.calls.Load() != 0 {
			t.Fatal("nothing may be sent when the keys are not read")
		}
	}
}

func TestAReplicaHoldingTooManyEntriesIsBehindAtOnce(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[4].mode = "stuck"
	p, _ := f.producer(t, true)
	p.Timeout = 5 * time.Second
	p.pending[f.replicas[4].Name].Store(MaxWaiting) // the lane already holds the maximum
	start := time.Now()
	res, _ := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if time.Since(start) > 2*time.Second {
		t.Fatal("a replica at its waiting limit must be reported behind at once ")
	}
	_ = res
	if f.clients[4].calls.Load() != 0 {
		t.Fatal("a replica at its waiting limit must not be sent the entry")
	}
}

func TestAHeadThatGoesBackRefusesToVote(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	f.keys.height = 100
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err != nil {
		t.Fatal(err)
	}
	f.keys.height = 90
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err == nil || !strings.Contains(err.Error(), "went back") {
		t.Fatalf("a head going back must refuse (QG63): %v", err)
	}
}

func TestAStaleBlockTimeRefusesToVote(t *testing.T) {
	f := newSignedFixture(t)
	f.keys.blockTime = time.Now().Add(-time.Hour)
	p, _ := f.producer(t, true)
	if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err == nil || !strings.Contains(err.Error(), "QG63") {
		t.Fatalf("a block an hour old must refuse (QG63): %v", err)
	}
}

func TestAnUnregisteredOrRetiredOrChangedQueueRefusesToVote(t *testing.T) {
	cases := map[string]queueregistry.Record{
		"not registered":   {},
		"retired":          {Found: true, Commitment: fixtureCommitment, Retired: true},
		"other commitment": {Found: true, Commitment: [32]byte{7}},
	}
	for label, rec := range cases {
		f := newSignedFixture(t)
		rec := rec
		f.keys.record = &rec
		p, _ := f.producer(t, true)
		if _, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct); err == nil || !strings.Contains(err.Error(), "QG61") {
			t.Fatalf("%s must refuse to vote (QG61): %v", label, err)
		}
	}
}

func TestClockFarFromTheChainRefusesToRun(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	if err := p.CheckClock(time.Now().Add(-time.Hour), 5*time.Minute); err == nil {
		t.Fatal("a clock an hour off the finalized block must refuse to run")
	}
	if err := p.CheckClock(time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("a clock in step must run: %v", err)
	}
}

func TestDuplicateReplicaNameRefuses(t *testing.T) {
	f := newSignedFixture(t)
	same := append([]SignedReplica(nil), f.replicas...)
	same[1].Name = same[0].Name
	if _, err := NewSignedProducer(true, f.genesis, []byte("q"), [32]byte{9}, fixtureCommitment, 1, same, SignedW, f.pins, f.keys); err == nil {
		t.Fatal("two replicas with one name must be refused (QG53)")
	}
}

// QG75: a replica still running when the quorum is reached is settled by Settle. A slow one
// that answers within the wait becomes confirmed; one that never answers stays pending, and
// is reported as timed out, not as a failure.
func TestSettleConfirmsASlowReplicaAndNamesAHungOneAsTimedOut(t *testing.T) {
	f := newSignedFixture(t)
	f.clients[3].mode = "slow"
	f.clients[4].mode = "hang"
	p, _ := f.producer(t, true)
	res, err := p.Append(context.Background(), f.entry, f.pub, f.sig, f.ct)
	if err != nil {
		t.Fatalf("W replies must confirm: %v", err)
	}
	p.Settle(&res, 2*time.Second)
	slow := f.replicas[3].Name
	hung := f.replicas[4].Name
	if !contains(res.Acked, slow) {
		t.Fatalf("the slow replica must be confirmed after Settle: %+v", res)
	}
	if len(res.Pending) != 1 || res.Pending[0] != hung {
		t.Fatalf("only the hung replica may stay pending: %+v", res)
	}
	if _, failed := res.Failed[hung]; failed {
		t.Fatalf("a replica that has not answered is timed out, not failed: %+v", res)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// storeFixture gives the producer five replicas that keep a chain, with short resend waits.
func storeFixture(t *testing.T) (*signedFixture, *SignedProducer) {
	t.Helper()
	f := newSignedFixture(t)
	for _, c := range f.clients {
		c.mode = "store"
	}
	p, _ := f.producer(t, true)
	p.Timeout = 2 * time.Second
	p.resendMin = 2 * time.Millisecond
	p.resendMax = 20 * time.Millisecond
	return f, p
}

func sendSeq(f *signedFixture, p *SignedProducer, seq uint64) error {
	e := f.entry
	e.Sequence = seq
	_, err := p.Append(context.Background(), e, f.pub, f.sig, f.ct)
	return err
}

// waitFor polls a background condition (a resend) with a bound: the test waits on the producer's
// state, not on a fixed time.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func noneBehind(f *signedFixture, p *SignedProducer) bool {
	for _, r := range f.replicas {
		if p.isBehind(r.Name) {
			return false
		}
	}
	return true
}

func allReplicasAt(f *signedFixture, seq uint64) bool {
	for _, c := range f.clients {
		if c.tipValue() != seq {
			return false
		}
	}
	return true
}

// A hiccup on each replica in turn: every replica misses a few entries, then comes back. The
// producer resends each gap in order, and sends keep succeeding without a restart.
func TestAHiccupOnEachReplicaInTurnIsResentWithoutARestart(t *testing.T) {
	f, p := storeFixture(t)
	var seq uint64
	for i := 0; i < 3; i++ {
		f.clients[i].setDown(true)
		for k := 0; k < 3; k++ {
			seq++
			if err := sendSeq(f, p, seq); err != nil {
				t.Fatalf("entry %d with replica %d down: %v", seq, i, err)
			}
		}
		f.clients[i].setDown(false)
		waitFor(t, "the replica to be caught up before the next one stops", func() bool { return noneBehind(f, p) })
	}
	waitFor(t, "every replica to be caught up", func() bool { return allReplicasAt(f, seq) && noneBehind(f, p) })
	seq++
	if err := sendSeq(f, p, seq); err != nil {
		t.Fatalf("send after the hiccups: %v", err)
	}
	waitFor(t, "the last entry on every replica", func() bool { return allReplicasAt(f, seq) && noneBehind(f, p) })
}

// A replica that comes back after a stop whose gap is still in the producer's recent entries is
// resent them and caught up.
func TestAReplicaBackAfterAShortStopIsCaughtUp(t *testing.T) {
	f, p := storeFixture(t)
	f.clients[4].setDown(true)
	for seq := uint64(1); seq <= 10; seq++ {
		if err := sendSeq(f, p, seq); err != nil {
			t.Fatalf("entry %d: %v", seq, err)
		}
	}
	f.clients[4].setDown(false)
	waitFor(t, "replica e to be caught up", func() bool {
		return f.clients[4].tipValue() == 10 && !p.isBehind(f.replicas[4].Name)
	})
}

// A replica that stays down past the producer's recent entries: sends keep confirming on the
// others, and the replica stays behind until repair fills the older entries.
func TestAReplicaDownPastTheBufferStaysBehindAndSendsContinue(t *testing.T) {
	f, p := storeFixture(t)
	f.clients[4].setDown(true)
	last := uint64(RecentEntries + 10)
	for seq := uint64(1); seq <= last; seq++ {
		start := time.Now()
		if err := sendSeq(f, p, seq); err != nil {
			t.Fatalf("entry %d must confirm on the other replicas: %v", seq, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("entry %d took %s with replica e down", seq, d)
		}
	}
	f.clients[4].setDown(false)
	if !p.isBehind(f.replicas[4].Name) {
		t.Fatal("replica e cannot be caught up from the producer's recent entries, and must stay behind")
	}
	// The node's own repair fills the older entries: once it holds the entries before the recent
	// ones, the producer's probe confirms and the rest is resent.
	f.clients[4].setTip(last - RecentEntries)
	waitFor(t, "replica e to be caught up after repair", func() bool {
		return f.clients[4].tipValue() == last && !p.isBehind(f.replicas[4].Name)
	})
}

// A wait that ends at its time limit marks the replica behind at the earliest entry that may still be unresolved,
// not at the entry before it: entry 1 is still in flight here, so the gap is entry 1, and entry 2 is not sent.
func TestAWaitThatTimesOutNamesTheEarliestUnresolvedEntry(t *testing.T) {
	f := newSignedFixture(t)
	p, _ := f.producer(t, true)
	p.Timeout = 100 * time.Millisecond
	r := p.Replicas[4]
	// Entry 1 holds its place and its call has not ended; entry 2 waits behind it; entry 3 waits behind entry 2.
	_, _, _ = p.reserveLane(r.Name, 1)
	_, mine2, _ := p.reserveLane(r.Name, 2)
	prev3, mine3, prevSeq3 := p.reserveLane(r.Name, 3)
	if prev3 != mine2 || prevSeq3 != 2 {
		t.Fatal("the lanes are not chained in order")
	}
	results := make(chan asked, 1)
	p.sendOne(context.Background(), r, &queuev1.AppendRequest{Sequence: 3}, [32]byte{3}, 3, results, prev3, mine3, prevSeq3, false)
	if got := p.gap[r.Name]; got != 1 {
		t.Fatalf("the gap is entry %d, want entry 1: entry 1 may still be the one the replica lacks", got)
	}
	close(mine2)
}
