package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sync"

	"google.golang.org/grpc/credentials"
)

// nodeKeys is the node key each provider's replica showed in this run. TLS takes any certificate that
// is valid for its provider, so the key that answered is the one to count: one node key counts once, and a
// provider whose replica shows a key another provider already showed is refused.
type nodeKeys struct {
	mu    sync.Mutex
	owner map[[32]byte][32]byte
}

func newNodeKeys() *nodeKeys {
	return &nodeKeys{owner: map[[32]byte][32]byte{}}
}

// claim records that provider's replica showed key. A key shown by another provider is refused.
func (n *nodeKeys) claim(key, provider [32]byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if p, ok := n.owner[key]; ok && p != provider {
		return fmt.Errorf("node key %x is already the node key of provider %x: one node key counts once", key[:4], p[:4])
	}
	n.owner[key] = provider
	return nil
}

// countedCredentials checks the node key of each TLS handshake against nodeKeys before the call goes on.
type countedCredentials struct {
	credentials.TransportCredentials
	keys     *nodeKeys
	provider [32]byte
}

func (c countedCredentials) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, raw)
	if err != nil {
		return conn, info, err
	}
	tlsInfo, ok := info.(credentials.TLSInfo)
	if !ok {
		// Plaintext on loopback has no certificate and no node key to count.
		return conn, info, nil
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		conn.Close()
		return nil, nil, errors.New("replica showed no certificate")
	}
	pub, ok := tlsInfo.State.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		conn.Close()
		return nil, nil, errors.New("replica's node key is not Ed25519")
	}
	var key [32]byte
	copy(key[:], pub)
	if err := c.keys.claim(key, c.provider); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, info, nil
}

func (c countedCredentials) Clone() credentials.TransportCredentials {
	return countedCredentials{TransportCredentials: c.TransportCredentials.Clone(), keys: c.keys, provider: c.provider}
}
