// Package queuetls is the TLS of the queue nodes (ADR-084 Amendment 3).
//
// The node's listener presents a leaf certificate whose key is the node's own Ed25519 key. The replica
// certificate (queuereplica) travels in an extension of that leaf, so the handshake carries the proof
// that the key belongs to a provider of the queue's replica set. TLS 1.3 only, no fallback.
//
// Verification is not the X.509 chain check: the leaf is self-signed by the node key, and the replica
// certificate is checked instead, against the provider's present key at the checker's finalized head.
// The handshake's CertificateVerify proves the peer holds the leaf key.
//
// No client certificate is asked for or checked (QG124). A producer, a consumer or a tenant reaches send,
// receive and ack with no certificate. The calls between replicas (repair, tips) carry the replica
// certificate inside their signed messages, and the node's own handler checks it per call.
package queuetls

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/queuereplica"
)

// ReplicaCertOID is the X.509 extension that carries the replica certificate. The arc is a placeholder
// until a registered enterprise number is assigned; it must be replaced before a public network.
var ReplicaCertOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1, 1}

// The extension is NOT critical: a client that does not know it (a producer, a consumer, any standard TLS
// library) must still accept the leaf, since it is not a node. The replica certificate is checked by the
// queue nodes that read it, not by the handshake alone.
const critical = false

// ErrRefused reports a peer whose replica certificate does not verify.
var ErrRefused = errors.New("queuetls: peer refused")

// Expect is what a verifier checks a replica certificate against.
type Expect struct {
	Genesis    [32]byte
	ReplicaSet [][32]byte // the provider accounts the admission committed to
	// Provider, when set, is the one provider the peer must be (the client dialed it). Zero means any
	// member of ReplicaSet (the server, which does not know who will connect).
	Provider *[32]byte
	// PresentKey reads a provider's present key at the checker's finalized head (ADR-049, QG73).
	PresentKey func(provider [32]byte) ([32]byte, error)
	Now        func() time.Time
}

// Leaf builds the node's TLS certificate: self-signed by the node key, valid as the replica certificate
// is (its issue time to its not-after), with the replica certificate in ReplicaCertOID.
func Leaf(priv ed25519.PrivateKey, replica queuereplica.Certificate) (tls.Certificate, error) {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return tls.Certificate{}, errors.New("queuetls: node key is not Ed25519")
	}
	var pubFixed [32]byte
	copy(pubFixed[:], pub)
	if pubFixed != replica.NodeKey {
		return tls.Certificate{}, errors.New("queuetls: the replica certificate names another node key")
	}
	raw, err := queuereplica.MarshalCertificate(replica)
	if err != nil {
		return tls.Certificate{}, err
	}
	extValue, err := asn1.Marshal(raw)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openinfra queue node"},
		NotBefore:    time.Unix(int64(replica.IssuedAt), 0),
		NotAfter:     time.Unix(int64(replica.NotAfter), 0),
		ExtraExtensions: []pkix.Extension{{
			Id: ReplicaCertOID, Critical: critical, Value: extValue,
		}},
	}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: nil}, nil
}

// replicaFromLeaf reads the replica certificate out of the leaf and checks the leaf's own key and window.
func replicaFromLeaf(raw [][]byte, now time.Time) (queuereplica.Certificate, [32]byte, error) {
	if len(raw) == 0 {
		return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: no certificate", ErrRefused)
	}
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: leaf key is not Ed25519", ErrRefused)
	}
	var key [32]byte
	copy(key[:], pub)
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: leaf outside its validity window", ErrRefused)
	}
	var val []byte
	found := false
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(ReplicaCertOID) {
			rest, err := asn1.Unmarshal(ext.Value, &val)
			if err != nil {
				return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: replica extension: %v", ErrRefused, err)
			}
			if len(rest) != 0 {
				return queuereplica.Certificate{}, [32]byte{}, fmt.Errorf("%w: bytes after the replica extension", ErrRefused)
			}
			found = true
		}
	}
	if !found {
		return queuereplica.Certificate{}, key, fmt.Errorf("%w: no replica certificate in the leaf", ErrRefused)
	}
	rc, err := queuereplica.ParseCertificate(val)
	if err != nil {
		return queuereplica.Certificate{}, key, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	return rc, key, nil
}

// Check verifies a peer's leaf against e: the replica certificate names the leaf's key, the genesis, a
// provider of the replica set (the dialed one when Expect.Provider is set), and verifies under that
// provider's present key now. It returns the provider and the certificate's not-after, so a caller can
// recheck the connection later (see Watch).
func Check(raw [][]byte, e Expect) (provider [32]byte, notAfter time.Time, err error) {
	now := e.Now()
	rc, leafKey, err := replicaFromLeaf(raw, now)
	if err != nil {
		return provider, notAfter, err
	}
	if rc.NodeKey != leafKey {
		return provider, notAfter, fmt.Errorf("%w: the replica certificate names another node key than the leaf", ErrRefused)
	}
	if e.Provider != nil && rc.Provider != *e.Provider {
		return provider, notAfter, fmt.Errorf("%w: the peer is provider %x, not the one dialed", ErrRefused, rc.Provider[:4])
	}
	member := false
	for _, p := range e.ReplicaSet {
		if p == rc.Provider {
			member = true
		}
	}
	if !member {
		return provider, notAfter, fmt.Errorf("%w: provider is not in this queue's replica set", ErrRefused)
	}
	if rc.Genesis != e.Genesis {
		return provider, notAfter, fmt.Errorf("%w: another chain", ErrRefused)
	}
	present, err := e.PresentKey(rc.Provider)
	if err != nil {
		return provider, notAfter, fmt.Errorf("%w: present key: %v", ErrRefused, err)
	}
	if err := queuereplica.Verify(rc, e.Genesis, rc.Provider, present, now); err != nil {
		return provider, notAfter, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	return rc.Provider, time.Unix(int64(rc.NotAfter), 0), nil
}

// ServerConfig is the listener's TLS: TLS 1.3, ALPN h2, the leaf above, and no client certificate asked for
// (QG124). The handshake does not check a client: every call that needs a replica certificate carries it in
// its signed message, and the node checks it there, per call. e is kept for callers that build it with the node.
func ServerConfig(leaf tls.Certificate, e Expect) *tls.Config {
	_ = e
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2"}, // gRPC needs ALPN h2 on both sides
		Certificates:     []tls.Certificate{leaf},
		CurvePreferences: pki.CurvePreferences(),
		ClientAuth:       tls.NoClientCert,
	}
}

// ReloadingServerConfig is ServerConfig for a node that renews its certificate without a restart:
// each handshake takes the leaf current at that moment, so a renewed leaf serves the next connection. A nil
// leaf refuses the handshake. The caller swaps the leaf only after the replica certificate is checked.
func ReloadingServerConfig(current func() *tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2"},
		CurvePreferences: pki.CurvePreferences(),
		ClientAuth:       tls.NoClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := current()
			if c == nil {
				return nil, errors.New("queuetls: no current leaf")
			}
			return c, nil
		},
	}
}

// ClientConfig is the TLS of a dialer. The node's certificate is checked by Check, with the dialed provider
// when Expect.Provider is set. No client certificate is presented (QG124): pass a nil leaf. The standard chain
// check is replaced, not skipped: the handshake still proves the leaf key, and Check proves the rest.
func ClientConfig(leaf *tls.Certificate, e Expect) *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2"},
		CurvePreferences: pki.CurvePreferences(),
		// The chain is verified by Check instead: the leaf is self-signed by the node key on purpose.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			_, _, err := Check(raw, e)
			return err
		},
	}
	if leaf != nil {
		cfg.Certificates = []tls.Certificate{*leaf}
	}
	return cfg
}

// Watch rechecks a connection's peer certificate every interval until ctx ends. recheck is a closure over
// the peer's Check (the caller keeps the chain read fresh). A failure calls onFail, which closes the
// connection. A certificate past its not-after fails at once. This is QG95 and QG103 of Amendment 3.
func Watch(done <-chan struct{}, interval time.Duration, notAfter time.Time, now func() time.Time, recheck func() error, onFail func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if !now().Before(notAfter) {
				onFail(fmt.Errorf("%w: the replica certificate has ended", ErrRefused))
				return
			}
			if err := recheck(); err != nil {
				onFail(err)
				return
			}
		}
	}
}
