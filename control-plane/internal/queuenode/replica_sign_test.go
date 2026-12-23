package queuenode

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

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

// A stored entry is signed only when the store says the replica is caught up, and
// the signed reply counts toward a quorum of one.
func TestAppendReplyIsSignedOnlyWhenCaughtUp(t *testing.T) {
	f := newFixture(t)
	signer, err := queuereplica.LoadOrCreateNodeKey(queuereplica.NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	f.signer, f.cert = signer, certFor(t, f, signer)

	// The fixture's store was not opened as a new replica: not caught up, so unsigned.
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("first"))
	var plain queuev1.AppendResponse
	if err := f.signed(t, PathAppend, req, &plain, f.caller, 7); err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(plain.Signature) != 0 || plain.Status != 0 {
		t.Fatal("a replica that is not caught up must not sign a vote")
	}

	// A new replica's store is caught up from the store's own marker.
	st, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: t.TempDir(),
		Now:         func() time.Time { return f.now },
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitCaughtUp(); err != nil { // the one-time init of a new replica (QG31)
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	f.store = st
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
	pub := signer.PublicKey()
	reply := queuestore.ReplicaReply{Key: pub, EntryHash: hash, Sequence: 1, Status: byte(resp.Status), Signature: resp.Signature}
	if err := queuestore.ConfirmAppend(1, f.genesis, [][32]byte{pub}, hash, 1, []queuestore.ReplicaReply{reply}); err != nil {
		t.Fatalf("the signed reply must count toward W=1: %v", err)
	}
	if string(resp.ReplicaKey) != string(pub[:]) {
		t.Fatal("the reply must carry the node's key")
	}
}

// The certificate is served as issued; a certificate for another key or chain is
// refused at construction, so a node never serves a mismatched pair.
func TestCertificateMustMatchTheNodeKeyAndChain(t *testing.T) {
	f := newFixture(t)
	signer, err := queuereplica.LoadOrCreateNodeKey(queuereplica.NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	cert := certFor(t, f, signer)
	f.signer, f.cert = signer, cert
	f.start(t)
	got, err := f.node.doReplicaCertificate()
	if err != nil {
		t.Fatal(err)
	}
	resp := got.(*queuev1.ReplicaCertificateResponse)
	if string(resp.NodeKey) != string(cert.NodeKey[:]) || resp.NotAfter != cert.NotAfter {
		t.Fatal("the node must serve its certificate as issued")
	}

	other, err := queuereplica.LoadOrCreateNodeKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	bad := *cert
	bad.NodeKey = other.PublicKey()
	if _, err := New(Config{Enabled: true, ListenAddr: "127.0.0.1:0", Store: f.store, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: &bad}); err == nil {
		t.Fatal("a certificate for another key must be refused at construction")
	}
}

// QG32: a certificate naming another provider is refused at construction.
func TestCertificateMustNameThisProvider(t *testing.T) {
	f := newFixture(t)
	signer, err := queuereplica.LoadOrCreateNodeKey(queuereplica.NodeKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	cert := certFor(t, f, signer)
	cert.Provider = [32]byte{0xee}
	if _, err := New(Config{Enabled: true, ListenAddr: "127.0.0.1:0", Store: f.store, Leases: f.leases,
		Genesis: f.genesis, Provider: f.provider, ReplayDir: f.replay, Admissions: f.admissions,
		Registry: f.registry, Signer: signer, Certificate: cert}); err == nil {
		t.Fatal("a certificate for another provider must be refused")
	}
}
