package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc/credentials"
)

// fakeTLS is a transport whose handshake reports a peer certificate with the given node key.
type fakeTLS struct {
	credentials.TransportCredentials
	key ed25519.PublicKey
}

func (f fakeTLS) Clone() credentials.TransportCredentials { return f }

func (f fakeTLS) ClientHandshake(_ context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	info := credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{PublicKey: f.key}},
	}}
	return raw, info, nil
}

// QG185: two replicas that show one node key, under two providers, count once. The second handshake is
// refused by the credentials themselves, not only by the registry; the same provider may come back.
func TestCountedCredentialsRefusesSecondProviderOnOneNodeKey(t *testing.T) {
	key := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	key[0] = 7
	keys := newNodeKeys()
	providerA, providerB := [32]byte{1}, [32]byte{2}
	a := countedCredentials{TransportCredentials: fakeTLS{key: key}, keys: keys, provider: providerA}
	b := countedCredentials{TransportCredentials: fakeTLS{key: key}, keys: keys, provider: providerB}

	handshake := func(c countedCredentials) error {
		client, server := net.Pipe()
		defer server.Close()
		defer client.Close()
		_, _, err := c.ClientHandshake(context.Background(), "replica", client)
		return err
	}
	if err := handshake(a); err != nil {
		t.Fatalf("first provider refused: %v", err)
	}
	if err := handshake(a); err != nil {
		t.Fatalf("same provider again refused: %v", err)
	}
	err := handshake(b)
	if err == nil || !strings.Contains(err.Error(), "one node key counts once") {
		t.Fatalf("second provider on one node key: got %v, want refusal", err)
	}
	// Clone keeps the same registry, so a cloned dialer is refused the same way.
	if err := handshake(b.Clone().(countedCredentials)); err == nil {
		t.Fatal("a cloned dialer must share the registry and refuse")
	}
}
