package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// separateStore opens a store whose state directory is apart from its own, as a
// signing node needs. It returns the store and the state directory.
func separateStore(t *testing.T, f *fixture) (*queuestore.Store, string) {
	t.Helper()
	state := t.TempDir()
	st, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: t.TempDir(), StateDir: state,
		Now:         func() time.Time { return f.now },
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st, state
}

// certFor issues a certificate for the signer's key, on the fixture's chain.
func certFor(t *testing.T, f *fixture, signer *queuereplica.NodeSigner) *queuereplica.Certificate {
	t.Helper()
	_, provPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: f.provider, NodeKey: signer.PublicKey(),
		Purpose: queuereplica.Purpose, IssuedAt: uint64(f.now.Unix()), NotAfter: uint64(f.now.Add(time.Hour).Unix())}
	copy(c.Signature[:], ed25519.Sign(provPriv, queuereplica.Message(c)))
	return &c
}

// A stored entry is signed only when the store is caught up; the one-time init of
// the replica is what makes it so, and the signed reply counts toward W=1.
func TestAppendReplyIsSignedOnlyWhenCaughtUp(t *testing.T) {
	f := newFixture(t)

	// A store that has not been initialised: the replica is not caught up, so unsigned.
	stA, stateA := separateStore(t, f)
	signerA, err := queuereplica.InitNodeKey(queuereplica.NodeKeyPath(stateA))
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.signer, f.cert = stA, signerA, certFor(t, f, signerA)
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("first"))
	var plain queuev1.AppendResponse
	if err := f.signed(t, PathAppend, req, &plain, f.caller, 7); err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(plain.Signature) != 0 || plain.Status != 0 {
		t.Fatal("a replica that is not caught up must not sign a vote")
	}

	// The one-time init of a new replica: the key and the state, together.
	stB, stateB := separateStore(t, f)
	signerB, err := InitReplica(stB, queuereplica.NodeKeyPath(stateB))
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.signer, f.cert = stB, signerB, certFor(t, f, signerB)
	f.start(t)
	req, e := f.appendReq(t, 1, [32]byte{}, []byte("first"))
	var resp queuev1.AppendResponse
	if err := f.signed(t, PathAppend, req, &resp, f.caller, 7); err != nil {
		t.Fatalf("append: %v", err)
	}
	if resp.Status != uint32(queuestore.StatusConfirmed) {
		t.Fatalf("a durable, caught-up entry must be signed with status 0x03, got %d", resp.Status)
	}
	hash, err := queueentry.EntryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	pub := signerB.PublicKey()
	reply := queuestore.ReplicaReply{Key: pub, EntryHash: hash, Sequence: 1, Status: byte(resp.Status), Signature: resp.Signature}
	if err := queuestore.ConfirmAppend(1, f.genesis, []queuestore.ReplicaRef{{Key: pub, Provider: f.provider}}, hash, 1, []queuestore.ReplicaReply{reply}); err != nil {
		t.Fatalf("the signed reply must count toward W=1: %v", err)
	}
	if string(resp.ReplicaKey) != string(pub[:]) {
		t.Fatal("the reply must carry the node's key")
	}
}

// The certificate is served as issued; a certificate for another key is refused at
// construction, so a node never serves a mismatched pair.
func TestCertificateMustMatchTheNodeKeyAndChain(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	cert := certFor(t, f, signer)
	f.store, f.signer, f.cert = st, signer, cert
	f.start(t)
	got, err := f.node.doReplicaCertificate()
	if err != nil {
		t.Fatal(err)
	}
	resp := got.(*queuev1.ReplicaCertificateResponse)
	if string(resp.NodeKey) != string(cert.NodeKey[:]) || resp.NotAfter != cert.NotAfter {
		t.Fatal("the node must serve its certificate as issued")
	}

	other, err := queuereplica.InitNodeKey(queuereplica.NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	bad := *cert
	bad.NodeKey = other.PublicKey()
	if _, err := New(Config{Enabled: true, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "127.0.0.1:0", Store: st, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: &bad}); err == nil {
		t.Fatal("a certificate for another key must be refused at construction")
	}
}

// QG32: a certificate naming another provider is refused at construction.
func TestCertificateMustNameThisProvider(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	cert := certFor(t, f, signer)
	cert.Provider = [32]byte{0xee}
	if _, err := New(Config{Enabled: true, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "127.0.0.1:0", Store: st, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: cert}); err == nil {
		t.Fatal("a certificate for another provider must be refused")
	}
}

// QG34: a signing node whose state directory is its store directory is refused, and
// the init refuses a key outside the state directory.
func TestSharedStateDirIsRefused(t *testing.T) {
	f := newFixture(t)
	shared, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: t.TempDir(),
		Now: func() time.Time { return f.now }, BlockHeight: func() uint64 { return 100 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(shared.Close)
	signer, err := queuereplica.InitNodeKey(queuereplica.NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Enabled: true, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "127.0.0.1:0", Store: shared, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer}); !errors.Is(err, ErrSharedStateDir) {
		t.Fatalf("a shared state directory must be refused: %v", err)
	}
	st, _ := separateStore(t, f)
	if _, err := InitReplica(st, queuereplica.NodeKeyPath(t.TempDir())); !errors.Is(err, ErrKeyOutsideState) {
		t.Fatalf("a key outside the state directory must be refused: %v", err)
	}
}

// QG35: one init for both. A key that exists refuses the init, and the state is not
// touched; a state that lost its tips while the key stayed cannot be re-initialised.
func TestInitReplicaRefusesAnExistingKey(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	first, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	st2, state2 := separateStore(t, f)
	keyPath := queuereplica.NodeKeyPath(state2)
	if _, err := queuereplica.InitNodeKey(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := InitReplica(st2, keyPath); !errors.Is(err, queuereplica.ErrKeyExists) {
		t.Fatalf("a state with a key must not be re-initialised: %v", err)
	}
	if err := st2.CheckNew(); err != nil {
		t.Fatal("the refused init must leave the state new, with no marker written")
	}
	again, err := queuereplica.LoadNodeKey(queuereplica.NodeKeyPath(state))
	if err != nil || again.PublicKey() != first.PublicKey() {
		t.Fatal("the key must be the one the init created")
	}
}

// A certificate that has ended refuses the node at start, before it serves anything.
func TestExpiredCertificateRefusesTheStart(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	cert := certFor(t, f, signer)
	cert.NotAfter = uint64(f.now.Unix())
	if _, err := New(Config{Enabled: true, MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30, ListenAddr: "127.0.0.1:0", Store: st, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: cert, Now: func() time.Time { return f.now }}); err == nil {
		t.Fatal("an expired certificate must refuse the start")
	}
}

// When the certificate ends while the node runs, the node stops signing its replies.
// The reply here is unsigned, so the check is the one under test, not the store state.
func TestSigningStopsWhenTheCertificateEnds(t *testing.T) {
	f := newFixture(t)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.signer, f.cert = st, signer, certFor(t, f, signer)
	f.start(t)
	req, entry := f.appendReq(t, 1, [32]byte{}, []byte("first"))
	_ = req
	f.now = f.now.Add(2 * time.Hour) // past the certificate's end
	var resp queuev1.AppendResponse
	f.node.signConfirmation(&resp, entry)
	if len(resp.Signature) != 0 || len(resp.ReplicaKey) != 0 {
		t.Fatal("an expired certificate must not sign a confirmation")
	}
}
