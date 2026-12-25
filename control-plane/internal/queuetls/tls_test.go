package queuetls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
)

type world struct {
	now      time.Time
	genesis  [32]byte
	provKey  ed25519.PrivateKey
	provider [32]byte
	stranger [32]byte
	node     ed25519.PrivateKey
	nodePub  [32]byte
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{now: time.Unix(1_800_000_000, 0)}
	_, w.provKey, _ = ed25519.GenerateKey(rand.Reader)
	copy(w.provider[:], w.provKey.Public().(ed25519.PublicKey))
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	copy(w.stranger[:], sk.Public().(ed25519.PublicKey))
	_, w.node, _ = ed25519.GenerateKey(rand.Reader)
	copy(w.nodePub[:], w.node.Public().(ed25519.PublicKey))
	w.genesis[0] = 7
	return w
}

// replica returns a replica certificate for the node key, signed by priv, valid for an hour from now.
func (w *world) replica(priv ed25519.PrivateKey, provider [32]byte, nodeKey [32]byte, issued, notAfter time.Time) queuereplica.Certificate {
	c := queuereplica.Certificate{Genesis: w.genesis, Provider: provider, NodeKey: nodeKey,
		Purpose: queuereplica.Purpose, IssuedAt: uint64(issued.Unix()), NotAfter: uint64(notAfter.Unix())}
	copy(c.Signature[:], ed25519.Sign(priv, queuereplica.Message(c)))
	return c
}

func (w *world) good() queuereplica.Certificate {
	return w.replica(w.provKey, w.provider, w.nodePub, w.now.Add(-time.Minute), w.now.Add(time.Hour))
}

func (w *world) expect(members ...[32]byte) Expect {
	return Expect{Genesis: w.genesis, ReplicaSet: members,
		PresentKey: func(p [32]byte) ([32]byte, error) { return p, nil }, // the account is the present key
		Now:        func() time.Time { return w.now }}
}

// rawLeaf builds a leaf whose key is leafKey and whose replica extension is rc, without Leaf's guard, so a
// test can present a mismatched pair.
func rawLeaf(t *testing.T, leafKey ed25519.PrivateKey, rc queuereplica.Certificate, notBefore, notAfter time.Time) [][]byte {
	t.Helper()
	raw, err := queuereplica.MarshalCertificate(rc)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := asn1Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub := leafKey.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "t"},
		NotBefore: notBefore, NotAfter: notAfter,
		ExtraExtensions: []pkix.Extension{{Id: ReplicaCertOID, Value: ext}}}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der}
}

// handshake runs one TLS 1.3 handshake over loopback and returns the client's and the server's errors.
func handshake(t *testing.T, srv, cli *tls.Config) (error, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		tc := tls.Server(c, srv)
		srvErr <- tc.Handshake()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, cli)
	cliErr := tc.Handshake()
	return cliErr, <-srvErr
}

func TestHandshakeAcceptsTheReplicaAndDialedProvider(t *testing.T) {
	w := newWorld(t)
	leaf, err := Leaf(w.node, w.good())
	if err != nil {
		t.Fatal(err)
	}
	dialed := w.provider
	e := w.expect(w.provider)
	e.Provider = &dialed
	cliErr, srvErr := handshake(t, ServerConfig(leaf, w.expect(w.provider)), ClientConfig(nil, e))
	if cliErr != nil || srvErr != nil {
		t.Fatalf("handshake: client %v, server %v", cliErr, srvErr)
	}
}

func TestHandshakeRefusesAWrongNodeKey(t *testing.T) {
	w := newWorld(t)
	// The leaf key is a stranger's; the replica certificate names the real node key.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	raw := rawLeaf(t, other, w.good(), w.now.Add(-time.Minute), w.now.Add(time.Hour))
	if _, _, err := Check(raw, w.expect(w.provider)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a leaf key other than the certificate's: %v, want refused", err)
	}
	if _, err := Leaf(other, w.good()); err == nil {
		t.Fatal("Leaf must not build a certificate for another node key")
	}
}

func TestCheckRefusesAnExpiredReplicaCertificate(t *testing.T) {
	w := newWorld(t)
	old := w.replica(w.provKey, w.provider, w.nodePub, w.now.Add(-2*time.Hour), w.now.Add(-time.Hour))
	raw := rawLeaf(t, w.node, old, w.now.Add(-2*time.Hour), w.now.Add(time.Hour))
	if _, _, err := Check(raw, w.expect(w.provider)); !errors.Is(err, ErrRefused) {
		t.Fatalf("an expired replica certificate: %v, want refused", err)
	}
}

func TestCheckRefusesAnExpiredLeaf(t *testing.T) {
	w := newWorld(t)
	raw := rawLeaf(t, w.node, w.good(), w.now.Add(-2*time.Hour), w.now.Add(-time.Hour))
	if _, _, err := Check(raw, w.expect(w.provider)); !errors.Is(err, ErrRefused) {
		t.Fatalf("an expired leaf: %v, want refused", err)
	}
}

func TestCheckRefusesAProviderOutsideTheReplicaSet(t *testing.T) {
	w := newWorld(t)
	raw := rawLeaf(t, w.node, w.good(), w.now.Add(-time.Minute), w.now.Add(time.Hour))
	if _, _, err := Check(raw, w.expect(w.stranger)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a provider outside the replica set: %v, want refused", err)
	}
}

func TestCheckRefusesAProviderNotDialed(t *testing.T) {
	w := newWorld(t)
	raw := rawLeaf(t, w.node, w.good(), w.now.Add(-time.Minute), w.now.Add(time.Hour))
	e := w.expect(w.provider, w.stranger)
	other := w.stranger
	e.Provider = &other
	if _, _, err := Check(raw, e); !errors.Is(err, ErrRefused) {
		t.Fatalf("a provider other than the one dialed: %v, want refused", err)
	}
}

func TestCheckRefusesAPresentKeyThatMovedOn(t *testing.T) {
	w := newWorld(t)
	raw := rawLeaf(t, w.node, w.good(), w.now.Add(-time.Minute), w.now.Add(time.Hour))
	e := w.expect(w.provider)
	e.PresentKey = func([32]byte) ([32]byte, error) { return w.stranger, nil }
	if _, _, err := Check(raw, e); !errors.Is(err, ErrRefused) {
		t.Fatalf("a replica certificate under a retired key: %v, want refused", err)
	}
}

// A client with no certificate still reaches the node (producer, consumer).
func TestServerAcceptsAClientWithoutACertificate(t *testing.T) {
	w := newWorld(t)
	leaf, err := Leaf(w.node, w.good())
	if err != nil {
		t.Fatal(err)
	}
	cliErr, srvErr := handshake(t, ServerConfig(leaf, w.expect(w.provider)), ClientConfig(nil, w.expect(w.provider)))
	if cliErr != nil || srvErr != nil {
		t.Fatalf("a client without a certificate: client %v, server %v", cliErr, srvErr)
	}
}

// QG124: the handshake asks for no client certificate and checks none, so a peer with a wrong one still gets
// through to the node, which checks the certificate in each signed call instead.
func TestServerDoesNotCheckAClientCertificateAtTheHandshake(t *testing.T) {
	w := newWorld(t)
	leaf, err := Leaf(w.node, w.good())
	if err != nil {
		t.Fatal(err)
	}
	_, strangerNode, _ := ed25519.GenerateKey(rand.Reader)
	var sp [32]byte
	copy(sp[:], strangerNode.Public().(ed25519.PublicKey))
	badRC := w.replica(w.provKey, w.stranger, sp, w.now.Add(-time.Minute), w.now.Add(time.Hour))
	badLeaf := tls.Certificate{Certificate: rawLeaf(t, strangerNode, badRC, w.now.Add(-time.Minute), w.now.Add(time.Hour)), PrivateKey: strangerNode}
	cliErr, srvErr := handshake(t, ServerConfig(leaf, w.expect(w.provider)), ClientConfig(&badLeaf, w.expect(w.provider)))
	if cliErr != nil || srvErr != nil {
		t.Fatalf("handshake with a wrong client certificate: client %v, server %v", cliErr, srvErr)
	}
}

func TestWatchClosesTheConnectionOnAFailedRecheck(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	failed := make(chan error, 1)
	now := time.Unix(1_800_000_000, 0)
	go Watch(done, time.Millisecond, now.Add(time.Hour), func() time.Time { return now },
		func() error { return ErrRefused }, func(err error) { failed <- err })
	select {
	case err := <-failed:
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("onFail got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a failed recheck did not close the connection")
	}
}

func asn1Marshal(v []byte) ([]byte, error) { return asn1.Marshal(v) }
