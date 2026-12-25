package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// grpcRepairPeer asks one real queue node over its signed gRPC route. down makes it unreachable;
// lieBody makes its bodies fail the hash check.
type grpcRepairPeer struct {
	name     string
	provider [32]byte
	client   queuev1.QueueServiceClient
	down     bool
	lieBody  bool
}

func (p *grpcRepairPeer) Name() string { return p.name }

func (p *grpcRepairPeer) Provider() [32]byte { return p.provider }

func (p *grpcRepairPeer) Answer(ctx context.Context, q queuenode.RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if p.down {
		return queuestore.RepairAnswer{}, false, errors.New("unreachable")
	}
	resp, err := p.client.RepairAnswer(ctx, &queuev1.RepairAnswerRequest{QueueId: q.QueueID, ProducerKey: q.Producer[:],
		Sequence: q.Sequence, Challenge: q.Challenge[:], ReplicaSet: q.ReplicaSet, ReplicaCertificate: q.Certificate})
	if err != nil {
		return queuestore.RepairAnswer{}, false, err
	}
	if !resp.Found {
		return queuestore.RepairAnswer{}, false, nil
	}
	var a queuestore.RepairAnswer
	copy(a.Key[:], resp.ReplicaKey)
	copy(a.Provider[:], resp.Provider)
	copy(a.EntryHash[:], resp.EntryHash)
	a.Height = resp.Height
	a.Signature = resp.Signature
	a.Certificate = resp.ReplicaCertificate
	return a, true, nil
}

func (p *grpcRepairPeer) Read(ctx context.Context, q queuenode.RepairQuery) ([]queuenode.RepairBody, error) {
	if p.down {
		return nil, errors.New("unreachable")
	}
	resp, err := p.client.RepairRead(ctx, &queuev1.RepairReadRequest{QueueId: q.QueueID, ProducerKey: q.Producer[:],
		FromSequence: q.Sequence, MaxEntries: q.MaxEntries, MaxBytes: q.MaxBytes, ReplicaSet: q.ReplicaSet, ReplicaCertificate: q.Certificate})
	if err != nil {
		return nil, err
	}
	var out []queuenode.RepairBody
	for _, b := range resp.Bodies {
		var e queueentry.Entry
		e.QueueID = q.QueueID
		copy(e.ProducerKey[:], q.Producer[:])
		e.Sequence = b.Sequence
		copy(e.PrevEntryHash[:], b.PrevEntryHash)
		e.Group = b.Group
		copy(e.PayloadHash[:], b.PayloadHash)
		copy(e.CiphertextHash[:], b.CiphertextHash)
		e.Deadline = b.Deadline
		if p.lieBody {
			e.PayloadHash[0] ^= 1
		}
		out = append(out, queuenode.RepairBody{Entry: e, Signature: b.ProducerSignature, Ciphertext: b.Ciphertext})
	}
	return out, nil
}

// repairSetup sends n entries through the five real replicas. It returns the environment, a fresh
// empty store for the behind replica (provider 0), and the repairer that fills it from nodes 1 to 4.
// allStored waits until every replica holds the producer's entry seq. A send returns at W of the five while the
// others are still storing, and the repairs below count on all of them.
func allStored(t *testing.T, env *fiveEnv, seq uint64) {
	t.Helper()
	// Drain returns once every replica call the producer started has ended, so each node has
	// answered: no sleep and no fixed deadline to tune on a slow runner.
	if !env.sp.Drain(time.Minute) {
		t.Fatal("replica calls still running after a minute")
	}
	for i, nd := range env.nodes {
		if tip := nd.store.Tip(env.queueID[:], producerShortOf(env)); tip < seq {
			t.Fatalf("replica %d stores up to %d after its call ended, want %d", i, tip, seq)
		}
	}
}

func repairSetup(t *testing.T, n int) (*fiveEnv, *queuestore.Store, *queuenode.Repairer, []*grpcRepairPeer) {
	t.Helper()
	env := newFive(t, 1, -1)
	for seq := uint64(1); seq <= uint64(n); seq++ {
		if _, err := env.send(t, seq, "payload"); err != nil {
			t.Fatalf("send %d: %v", seq, err)
		}
	}
	allStored(t, env, uint64(n))
	store, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(), Now: time.Now,
		BlockHeight: func() uint64 { return 100 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	var set [][]byte
	for _, a := range env.accounts {
		a := a
		set = append(set, a[:])
	}
	// The behind replica's caller: a node key, certified by its provider's key (ADR-084 Amendment 2).
	callerPub, callerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var callerNode [32]byte
	copy(callerNode[:], callerPub)
	c := queuereplica.Certificate{Genesis: env.genesis, Provider: env.accounts[0], NodeKey: callerNode,
		Purpose: queuereplica.Purpose, IssuedAt: uint64(time.Now().Add(-time.Minute).Unix()), NotAfter: uint64(time.Now().Add(time.Hour).Unix())}
	copy(c.Signature[:], ed25519.Sign(env.provKeys[0], queuereplica.Message(c)))
	callerCert, err := queuereplica.MarshalCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	env.callerKey = callerPriv
	var peers []*grpcRepairPeer
	var repPeers []queuenode.RepairPeer
	for i := 1; i < len(env.nodes); i++ {
		nd := env.nodes[i]
		p := &grpcRepairPeer{name: nd.addr, provider: nd.provider, client: queuev1.NewQueueServiceClient(
			signedDial(t, nd.addr, callerPriv, env.genesis, nd.provider, nd.lease, dialOpts{}))}
		peers = append(peers, p)
		repPeers = append(repPeers, p)
	}
	r := &queuenode.Repairer{
		Store: store, Genesis: env.genesis, Self: env.accounts[0], W: queuequorum.SignedW,
		Book: queuestore.NewChallengeBook(), Peers: repPeers, ReplicaSet: set,
		// QG99: the present key of a provider is its account key, which certifies the node key.
		PresentKey: func(p [32]byte) ([32]byte, error) { return p, nil },
		Producers:  [][]byte{env.producer.PublicKey()},
		Head:       func() (uint64, error) { return 100, nil },
		CallerCert: callerCert,
	}
	return env, store, r, peers
}

func TestFiveRepairCatchesUpAFreshReplica(t *testing.T) {
	env, store, r, _ := repairSetup(t, 3)
	pk := producerShortOf(env)
	rep, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 3)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if rep.Stored != 3 || store.Tip(env.queueID[:], pk) != 3 {
		t.Fatalf("stored %d, tip %d", rep.Stored, store.Tip(env.queueID[:], pk))
	}
}

func TestFiveRepairWaitsForAQuorumThenFinishes(t *testing.T) {
	env, store, r, peers := repairSetup(t, 3)
	pk := producerShortOf(env)
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 3); err != nil {
		t.Fatal(err)
	}
	// Three entries go by. Two peers are unreachable, so only two answers reach the W=3 quorum.
	for seq := uint64(4); seq <= 6; seq++ {
		if _, err := env.send(t, seq, "payload"); err != nil {
			t.Fatalf("send %d: %v", seq, err)
		}
	}
	allStored(t, env, 6)
	peers[0].down, peers[1].down = true, true
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 4, 6); err == nil {
		t.Fatal("repaired with two of four replicas reachable")
	}
	if store.Tip(env.queueID[:], pk) != 3 {
		t.Fatal("entries stored without a quorum")
	}
	peers[0].down, peers[1].down = false, false
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 4, 6); err != nil {
		t.Fatalf("after the peers came back: %v", err)
	}
	if store.Tip(env.queueID[:], pk) != 6 {
		t.Fatalf("tip %d after repair, want 6", store.Tip(env.queueID[:], pk))
	}
}

func TestFiveRepairIgnoresAKeyRotatedSinceTheSend(t *testing.T) {
	env, store, r, _ := repairSetup(t, 2)
	pk := producerShortOf(env)
	// Provider of node 1 rotated: its present key is new; it still answers with the old node key.
	rotated := func(p [32]byte) ([32]byte, error) {
		if p != env.nodes[1].provider {
			return p, nil
		}
		var fresh [32]byte
		rand.Read(fresh[:])
		return fresh, nil
	}
	r.PresentKey = rotated
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 2); err != nil {
		t.Fatalf("three other providers agree, the rotated one must not block: %v", err)
	}
	if store.Tip(env.queueID[:], pk) != 2 {
		t.Fatal("repair did not finish")
	}
}

func TestFiveRepairTakesTheBodyFromAnHonestPeer(t *testing.T) {
	env, store, r, peers := repairSetup(t, 2)
	pk := producerShortOf(env)
	peers[0].lieBody = true
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 2); err != nil {
		t.Fatalf("with one lying peer: %v", err)
	}
	got, err := store.Get(env.queueID[:], pk, 1)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := env.nodes[0].store.Get(env.queueID[:], pk, 1)
	h1, _ := queueentry.EntryHash(got.Entry)
	h2, _ := queueentry.EntryHash(want.Entry)
	if h1 != h2 {
		t.Fatal("stored body is the lying peer's")
	}
}

func TestFiveRepairKeepsBothEntriesOnAFork(t *testing.T) {
	env, _, r, _ := repairSetup(t, 3)
	pk := producerShortOf(env)
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 3); err != nil {
		t.Fatal(err)
	}
	// The behind replica holds a different entry 3, signed by the same producer.
	orig, err := env.nodes[0].store.Get(env.queueID[:], pk, 3)
	if err != nil {
		t.Fatal(err)
	}
	fork := orig.Entry
	fork.Group = []byte("forked")
	ct := []byte("forked-ciphertext")
	fork.CiphertextHash = sha256.Sum256(ct)
	core, err := queueentry.CoreBytes(fork)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := env.producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	// A fork needs its own store entry: write over a fresh replica that holds 1 and 2 only.
	fresh, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(), Now: time.Now,
		BlockHeight: func() uint64 { return 100 }})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	for seq := uint64(1); seq <= 2; seq++ {
		s, _ := env.nodes[0].store.Get(env.queueID[:], pk, seq)
		if err := fresh.Append(s.Entry, s.Signature, s.Ciphertext); err != nil {
			t.Fatal(err)
		}
	}
	if err := fresh.Append(fork, sig, ct); err != nil {
		t.Fatalf("seed fork: %v", err)
	}
	r.Store = fresh
	_, err = r.Repair(context.Background(), env.queueID[:], pk, 1, 3)
	if err == nil || !strings.Contains(err.Error(), "fork at sequence 3") {
		t.Fatalf("want a fork at 3, got %v", err)
	}
	rej, _ := fresh.Rejections(env.queueID[:], pk)
	if len(rej) == 0 {
		t.Fatal("the fork was not kept on disk")
	}
}

func producerShortOf(env *fiveEnv) [32]byte {
	return compositesig.ShortID(env.producer.PublicKey())
}

// The real client (queuenode.DialGRPCPeer) repairs a fresh replica over the five real nodes.
func TestFiveRepairOverTheRealPeerClient(t *testing.T) {
	env, store, r, _ := repairSetup(t, 3)
	var real []queuenode.RepairPeer
	for _, nd := range env.nodes[1:] {
		p, err := queuenode.DialGRPCPeer(nd.addr, nd.provider, env.callerKey, env.genesis)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		real = append(real, p)
	}
	r.Peers = real
	pk := producerShortOf(env)
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 3); err != nil {
		t.Fatalf("Repair over the real client: %v", err)
	}
	if store.Tip(env.queueID[:], pk) != 3 {
		t.Fatalf("tip %d, want 3", store.Tip(env.queueID[:], pk))
	}
}
