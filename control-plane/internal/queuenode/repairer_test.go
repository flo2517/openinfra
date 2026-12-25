package queuenode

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
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

var repairGenesis = [32]byte{7, 7, 7}

// testPeer is a healthy replica held in process. Its answers are signed as the node does.
type testPeer struct {
	name    string
	store   *queuestore.Store
	prov    [32]byte
	signKey ed25519.PrivateKey // the key it signs with
	nodeKey [32]byte           // the key it claims
	cert    []byte             // its replica certificate, signed by the provider's present key (QG99)
	down    bool
	lieBody bool
	replay  *queuestore.RepairAnswer // when set, answers with this earlier answer instead
	height  uint64                   // the block it signs as read at (0 means 1000)
}

func (p *testPeer) Name() string { return p.name }

func (p *testPeer) Provider() [32]byte { return p.prov }

func (p *testPeer) Answer(_ context.Context, q RepairQuery) (queuestore.RepairAnswer, bool, error) {
	if p.down {
		return queuestore.RepairAnswer{}, false, errors.New("down")
	}
	if p.replay != nil {
		return *p.replay, true, nil
	}
	st, err := p.store.Get(q.QueueID, q.Producer, q.Sequence)
	if errors.Is(err, queuestore.ErrExpired) {
		return queuestore.RepairAnswer{Expired: true}, false, nil
	}
	if errors.Is(err, queuestore.ErrNotFound) {
		return queuestore.RepairAnswer{}, false, nil
	}
	if err != nil {
		return queuestore.RepairAnswer{}, false, err
	}
	h, _ := queueentry.EntryHash(st.Entry)
	height := uint64(1000)
	if p.height != 0 {
		height = p.height
	}
	sig := ed25519.Sign(p.signKey, queuestore.RepairAnswerMessage(repairGenesis, p.prov, q.QueueID, q.Challenge, h, q.Sequence, height))
	return queuestore.RepairAnswer{Key: p.nodeKey, Provider: p.prov, EntryHash: h, Height: height, Signature: sig, Certificate: p.cert}, true, nil
}

func (p *testPeer) Read(_ context.Context, q RepairQuery) ([]RepairBody, error) {
	if p.down {
		return nil, errors.New("down")
	}
	var out []RepairBody
	for seq := q.Sequence; len(out) < int(q.MaxEntries); seq++ {
		st, err := p.store.Get(q.QueueID, q.Producer, seq)
		if errors.Is(err, queuestore.ErrNotFound) || errors.Is(err, queuestore.ErrExpired) {
			break
		}
		if err != nil {
			return nil, err
		}
		b := RepairBody{Entry: st.Entry, Signature: st.Signature, Ciphertext: st.Ciphertext}
		if p.lieBody {
			b.Entry.PayloadHash[0] ^= 1
		}
		out = append(out, b)
	}
	return out, nil
}

type repairWorld struct {
	producer *compositesig.PrivateKey
	queueID  []byte
	chain    []RepairBody // the producer's signed entries 1..n
	peers    []*testPeer
	present  map[[32]byte][32]byte // provider -> present node key at the head
	set      [][]byte
}

func newRepairWorld(t *testing.T, n int) *repairWorld {
	t.Helper()
	w := &repairWorld{queueID: []byte("repair-q"), present: map[[32]byte][32]byte{}}
	var err error
	w.producer, err = compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var prev [32]byte
	for seq := uint64(1); seq <= uint64(n); seq++ {
		ct := []byte{byte(seq), 'c'}
		e := queueentry.Entry{QueueID: w.queueID, ProducerKey: w.producer.ShortID(), Sequence: seq,
			PrevEntryHash: prev, Group: []byte("g"), PayloadHash: sha256.Sum256([]byte{byte(seq)}),
			CiphertextHash: sha256.Sum256(ct), Deadline: 5000}
		core, err := queueentry.CoreBytes(e)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := w.producer.Sign(appendContext, core)
		if err != nil {
			t.Fatal(err)
		}
		w.chain = append(w.chain, RepairBody{Entry: e, Signature: sig, Ciphertext: ct})
		prev, _ = queueentry.EntryHash(e)
	}
	// Five providers. Each has an account key, which is its present key and the provider id, and a
	// node key that signs repair answers. The account key certifies the node key (QG99): an answer
	// counts only with that certificate, as in production.
	now := time.Now()
	for i := 0; i < 5; i++ {
		acct, acctPriv, _ := ed25519.GenerateKey(rand.Reader)
		var prov [32]byte
		copy(prov[:], acct)
		npub, npriv, _ := ed25519.GenerateKey(rand.Reader)
		var nk [32]byte
		copy(nk[:], npub)
		w.present[prov] = prov
		c := queuereplica.Certificate{Genesis: repairGenesis, Provider: prov, NodeKey: nk, Purpose: queuereplica.Purpose,
			IssuedAt: uint64(now.Add(-time.Minute).Unix()), NotAfter: uint64(now.Add(time.Hour).Unix())}
		copy(c.Signature[:], ed25519.Sign(acctPriv, queuereplica.Message(c)))
		raw, err := queuereplica.MarshalCertificate(c)
		if err != nil {
			t.Fatal(err)
		}
		priv := npriv
		w.set = append(w.set, prov[:])
		if i == 0 {
			continue // the behind replica
		}
		st, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(),
			Now: time.Now, BlockHeight: func() uint64 { return 100 }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		for _, b := range w.chain {
			if err := st.Append(b.Entry, b.Signature, b.Ciphertext); err != nil {
				t.Fatal(err)
			}
		}
		w.peers = append(w.peers, &testPeer{name: "peer", store: st, prov: prov, signKey: priv, nodeKey: nk, cert: raw})
	}
	return w
}

// behind returns a repairer for an empty replica that is the fifth provider.
func (w *repairWorld) behind(t *testing.T, store *queuestore.Store) *Repairer {
	t.Helper()
	var self [32]byte
	copy(self[:], w.set[0])
	return &Repairer{
		Store: store, Genesis: repairGenesis, Self: self, W: 3, Book: queuestore.NewChallengeBook(),
		Peers: peersOf(w), ReplicaSet: w.set,
		PresentKey: func(p [32]byte) ([32]byte, error) {
			k, ok := w.present[p]
			if !ok {
				return [32]byte{}, errors.New("no present key")
			}
			return k, nil
		},
		Producers: [][]byte{w.producer.PublicKey()},
		Head:      func() (uint64, error) { return 1000, nil },
	}
}

func peersOf(w *repairWorld) []RepairPeer {
	var out []RepairPeer
	for _, p := range w.peers {
		out = append(out, p)
	}
	return out
}

func newBehindStore(t *testing.T) *queuestore.Store {
	t.Helper()
	st, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(),
		Now: time.Now, BlockHeight: func() uint64 { return 100 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func (w *repairWorld) producerKey() [32]byte { return w.producer.ShortID() }

func TestRepairCatchesUpFromAQuorum(t *testing.T) {
	w := newRepairWorld(t, 3)
	store := newBehindStore(t)
	rep, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 3)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if rep.Stored != 3 || store.Tip(w.queueID, w.producerKey()) != 3 {
		t.Fatalf("stored %d, tip %d; want 3 and 3", rep.Stored, store.Tip(w.queueID, w.producerKey()))
	}
}

func TestRepairWaitsForAReplicaThatWasDownThenUp(t *testing.T) {
	w := newRepairWorld(t, 3)
	store := newBehindStore(t)
	w.peers[0].down, w.peers[1].down = true, true // only two of four answer: W=3 is not met
	r := w.behind(t, store)
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err == nil {
		t.Fatal("repaired with two of four replicas answering")
	}
	if store.Tip(w.queueID, w.producerKey()) != 0 {
		t.Fatal("entries stored without a quorum")
	}
	w.peers[0].down, w.peers[1].down = false, false
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err != nil {
		t.Fatalf("Repair after the replicas came back: %v", err)
	}
	if store.Tip(w.queueID, w.producerKey()) != 3 {
		t.Fatal("repair did not finish after the replicas came back")
	}
}

func TestRepairIgnoresAnAnswerFromAKeyRotatedSinceTheSend(t *testing.T) {
	w := newRepairWorld(t, 2)
	store := newBehindStore(t)
	// Provider 1 rotated: its present key is new, but it still signs with the old key.
	var fresh [32]byte
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(fresh[:], pub)
	w.present[w.peers[0].prov] = fresh
	if _, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 2); err != nil {
		t.Fatalf("three other providers agree, the rotated one must not block: %v", err)
	}
	// With two rotated, only two answers count and the repair refuses.
	store2 := newBehindStore(t)
	w.present[w.peers[1].prov] = fresh
	if _, err := w.behind(t, store2).Repair(context.Background(), w.queueID, w.producerKey(), 1, 2); err == nil {
		t.Fatal("repaired with two providers' answers signed by superseded keys")
	}
}

func TestRepairTakesTheBodyFromAnHonestPeer(t *testing.T) {
	w := newRepairWorld(t, 2)
	store := newBehindStore(t)
	w.peers[0].lieBody = true
	rep, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 2)
	if err != nil {
		t.Fatalf("Repair with one lying peer: %v", err)
	}
	if rep.Stored != 2 {
		t.Fatalf("stored %d, want 2", rep.Stored)
	}
	got, _ := store.Get(w.queueID, w.producerKey(), 1)
	want, _ := queueentry.EntryHash(w.chain[0].Entry)
	have, _ := queueentry.EntryHash(got.Entry)
	if have != want {
		t.Fatal("the stored body is the lying peer's")
	}
}

func TestRepairRefusesAnAnswerReplayedFromAnEarlierChallenge(t *testing.T) {
	w := newRepairWorld(t, 1)
	store := newBehindStore(t)
	// Peer 0 answers with an answer it made for some other challenge.
	old := queuestore.RepairAnswer{}
	h, _ := queueentry.EntryHash(w.chain[0].Entry)
	var stale [32]byte
	rand.Read(stale[:])
	p := w.peers[0]
	old.Key, old.Provider, old.EntryHash, old.Height = p.nodeKey, p.prov, h, 1000
	old.Signature = ed25519.Sign(p.signKey, queuestore.RepairAnswerMessage(repairGenesis, p.prov, w.queueID, stale, h, 1, 1000))
	p.replay = &old
	if _, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 1); err != nil {
		t.Fatalf("three honest answers must still carry it: %v", err)
	}
	// If only the replayed one answered and the rest are down, nothing is accepted.
	store2 := newBehindStore(t)
	for _, q := range w.peers[1:] {
		q.down = true
	}
	if _, err := w.behind(t, store2).Repair(context.Background(), w.queueID, w.producerKey(), 1, 1); err == nil {
		t.Fatal("a replayed answer counted toward the quorum")
	}
}

func TestRepairStopsAtAHoleAndAtAFork(t *testing.T) {
	w := newRepairWorld(t, 3)
	// A hole: the replica is empty and asked to start at 2.
	empty := newBehindStore(t)
	if _, err := w.behind(t, empty).Repair(context.Background(), w.queueID, w.producerKey(), 2, 3); err == nil || !strings.Contains(err.Error(), "hole") {
		t.Fatalf("a repair from 2 onto an empty replica was not refused as a hole: %v", err)
	}
	// A fork: the replica holds a different entry 2, signed by the same producer.
	store := newBehindStore(t)
	if _, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 1); err != nil {
		t.Fatal(err)
	}
	fork := w.chain[1].Entry
	fork.Group = []byte("other")
	fork.CiphertextHash = sha256.Sum256([]byte{2, 'x'})
	core, _ := queueentry.CoreBytes(fork)
	sig, _ := w.producer.Sign(appendContext, core)
	if err := store.Append(fork, sig, []byte{2, 'x'}); err != nil {
		t.Fatalf("local fork seed: %v", err)
	}
	_, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 3)
	var f ErrRepairFork
	if !errors.As(err, &f) || f.Sequence != 2 {
		t.Fatalf("want a fork at 2, got %v", err)
	}
	if len(f.LocalSignature) == 0 || len(f.QuorumSignature) == 0 {
		t.Fatal("fork report lacks a signature")
	}
	rej, _ := store.Rejections(w.queueID, w.producerKey())
	if len(rej) == 0 {
		t.Fatal("fork not kept on disk as a proof")
	}
}

// QG88: one provider whose present key cannot be read must not stop the repair: its vote is lost,
// and the other providers still make the quorum.
func TestRepairSurvivesAnUnreadableProviderKey(t *testing.T) {
	w := newRepairWorld(t, 2)
	store := newBehindStore(t)
	r := w.behind(t, store)
	unreadable := w.peers[0].prov
	r.PresentKey = func(p [32]byte) ([32]byte, error) {
		if p == unreadable {
			return [32]byte{}, errors.New("rpc down for this key")
		}
		k, ok := w.present[p]
		if !ok {
			return [32]byte{}, errors.New("no present key")
		}
		return k, nil
	}
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 2); err != nil {
		t.Fatalf("one unreadable key stopped the repair: %v", err)
	}
	if store.Tip(w.queueID, w.producerKey()) != 2 {
		t.Fatal("repair did not finish")
	}
}

// QG90: a normal send of an entry the repair is also storing runs at the same moment (run under
// -race). Both must end with the entry stored once, and neither may fail.
func TestRepairAndASendOfTheSameEntryRunTogether(t *testing.T) {
	w := newRepairWorld(t, 3)
	store := newBehindStore(t)
	r := w.behind(t, store)
	done := make(chan error, 1)
	go func() {
		e := w.chain[0]
		done <- store.Append(e.Entry, e.Signature, e.Ciphertext)
	}()
	if _, err := r.Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err != nil {
		t.Fatalf("Repair beside a send: %v", err)
	}
	if err := <-done; err != nil && !errors.Is(err, queuestore.ErrAlreadyStored) {
		t.Fatalf("send beside a repair: %v", err)
	}
	if store.Tip(w.queueID, w.producerKey()) != 3 {
		t.Fatalf("tip %d, want 3", store.Tip(w.queueID, w.producerKey()))
	}
}

// QG99: an answer counts only with a replica certificate that the provider's present key signed, for
// its provider, group and node key. Two peers without a certificate, or with one signed by another
// key, leave the repair two answers short of its quorum of three, and nothing is stored.
func TestRepairCountsOnlyCertifiedAnswers(t *testing.T) {
	for name, damage := range map[string]func(p *testPeer){
		"no certificate": func(p *testPeer) { p.cert = nil },
		"forged certificate": func(p *testPeer) {
			_, forger, _ := ed25519.GenerateKey(rand.Reader)
			c := queuereplica.Certificate{Genesis: repairGenesis, Provider: p.prov, NodeKey: p.nodeKey,
				Purpose: queuereplica.Purpose, IssuedAt: uint64(time.Now().Add(-time.Minute).Unix()),
				NotAfter: uint64(time.Now().Add(time.Hour).Unix())}
			copy(c.Signature[:], ed25519.Sign(forger, queuereplica.Message(c)))
			raw, err := queuereplica.MarshalCertificate(c)
			if err != nil {
				panic(err)
			}
			p.cert = raw
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRepairWorld(t, 3)
			store := newBehindStore(t)
			damage(w.peers[0])
			damage(w.peers[1])
			if _, err := w.behind(t, store).Repair(context.Background(), w.queueID, w.producerKey(), 1, 3); err == nil {
				t.Fatal("repaired from two uncertified answers")
			}
			if store.Tip(w.queueID, w.producerKey()) != 0 {
				t.Fatal("entries stored from uncertified answers")
			}
		})
	}
}
