package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/internal/queuetls"
)

// repairWiring is what a repairer needs from the program: the replica sets from the owners'
// bundles, the peers' addresses, this node's key and certificate, and the present-key reader.
type repairWiring struct {
	genesis  [32]byte
	provider [32]byte
	signer   *queuereplica.NodeSigner
	// certMu guards certRaw, which the reloader swaps on a renewal.
	certMu     sync.RWMutex
	certRaw    []byte
	bundles    map[string]*queueregistry.Bundle // by queue id, hex
	peerAddrs  map[[32]byte]string              // provider -> address
	presentKey func(ctx context.Context, account [32]byte) ([32]byte, error)
	head       func() (uint64, error)
	clients    map[[32]byte]*queuenode.GRPCPeer
	clientMu   sync.Mutex // QG136: the behind check and the repair loop dial peers at the same time
	// tls is the node's TLS material for peers off loopback (ADR-084 Amendment 3). Nil when the node has no key.
	tls *tlsState
}

// tlsState is the node's TLS material: the leaf it presents (renewed in place) and the union of the
// replica sets its bundles name.
type tlsState struct {
	leaf atomic.Pointer[tls.Certificate]
	set  [][32]byte
}

// cert returns the replica certificate the repair signs with now.
func (w *repairWiring) cert() []byte {
	w.certMu.RLock()
	defer w.certMu.RUnlock()
	return w.certRaw
}

// setCert replaces the replica certificate after a renewal has been checked.
func (w *repairWiring) setCert(raw []byte) {
	w.certMu.Lock()
	defer w.certMu.Unlock()
	w.certRaw = raw
}

// parsePeers reads --repair-peer flags: provider_hex=host:port.
func parsePeers(list []string) (map[[32]byte]string, error) {
	out := map[[32]byte]string{}
	for _, v := range list {
		k, addr, ok := strings.Cut(v, "=")
		if !ok || addr == "" {
			return nil, fmt.Errorf("--repair-peer %q: want provider_hex=host:port", v)
		}
		p, err := hex32(k)
		if err != nil {
			return nil, fmt.Errorf("--repair-peer %q: %w", v, err)
		}
		// A peer off loopback is reached over TLS 1.3 only (ADR-084 Amendment 3); repairer() refuses it without
		// the node's TLS material.
		out[p] = addr
	}
	return out, nil
}

// repairer builds the repairer for one chain. The replica set comes from the owner's bundle; a
// provider with no address is left out and counts for no answer (QG88).
func (w *repairWiring) repairer(store *queuestore.Store, queueID []byte, producer [32]byte) (*queuenode.Repairer, error) {
	b, ok := w.bundles[hex.EncodeToString(queueID)]
	if !ok {
		return nil, errors.New("repair: no owner bundle for this queue")
	}
	if len(b.Replicas) == 0 {
		return nil, errors.New("repair: the bundle does not list its replicas")
	}
	if w.signer == nil || len(w.cert()) == 0 {
		return nil, errors.New("repair: the node needs its node key and certificate")
	}
	var set [][]byte
	var peers []queuenode.RepairPeer
	for _, p := range b.Replicas {
		p := p
		set = append(set, p[:])
		if p == w.provider {
			continue
		}
		addr, ok := w.peerAddrs[p]
		if !ok {
			continue
		}
		c, err := w.client(p, addr)
		if err != nil {
			return nil, err
		}
		peers = append(peers, c)
	}
	var producers [][]byte
	producers = append(producers, b.Policy.Producers...)
	return &queuenode.Repairer{
		Store: store, Genesis: w.genesis, Self: w.provider, W: queuequorum.SignedW,
		Book: queuestore.NewChallengeBook(), Peers: peers, ReplicaSet: set,
		PresentKey: func(p [32]byte) ([32]byte, error) {
			ctx, cancel := context.WithTimeout(context.Background(), queuenode.RepairPeerTimeout)
			defer cancel()
			return w.presentKey(ctx, p)
		},
		Producers:  producers,
		Head:       w.head,
		CallerCert: w.cert(),
	}, nil
}

// client returns the (cached) signed client for one peer.
func (w *repairWiring) client(p [32]byte, addr string) (*queuenode.GRPCPeer, error) {
	w.clientMu.Lock()
	defer w.clientMu.Unlock()
	if c, ok := w.clients[p]; ok {
		return c, nil
	}
	var c *queuenode.GRPCPeer
	var err error
	if localAddress(addr) {
		c, err = queuenode.DialGRPCPeer(addr, p, w.signer.PrivateKey(), w.genesis)
	} else {
		if w.tls == nil {
			return nil, fmt.Errorf("repair peer %s: an address off loopback needs the node's key and replica certificate (TLS)", addr)
		}
		pp := p
		// QG124: no client certificate is presented; the replica certificate travels in each signed message.
		creds := queuetls.NewCredentials(nil, queuetls.Expect{
			Genesis: w.genesis, ReplicaSet: w.tls.set, Provider: &pp,
			PresentKey: func(k [32]byte) ([32]byte, error) { return w.presentKey(context.Background(), k) },
			Now:        time.Now,
		}, 0)
		c, err = queuenode.DialGRPCPeerTLS(addr, p, w.signer.PrivateKey(), w.genesis, creds)
	}
	if err != nil {
		return nil, err
	}
	w.clients[p] = c
	return c, nil
}

// loadWiringFiles reads the node key and certificate the repair signs with.
func loadWiringFiles(nodeKeyFile, certFile string) (*queuereplica.NodeSigner, []byte, error) {
	if nodeKeyFile == "" || certFile == "" {
		return nil, nil, nil
	}
	signer, err := queuereplica.LoadNodeKey(nodeKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("--node-key-file: %w", err)
	}
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return nil, nil, fmt.Errorf("--certificate-file: %w", err)
	}
	return signer, raw, nil
}

// interval is how often the self-started repair looks for due chains.
const repairLoopEvery = time.Second

// localAddress reports whether host:port names a loopback address. The check is on the address as
// written: a name other than localhost is refused, so no lookup can point a peer somewhere else.
func localAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// nodeTLS builds the node's TLS material from its node key and replica certificate (ADR-084 Amendment 3):
// the listener's configuration, which takes the leaf current at each handshake, and that leaf's state.
// The handshake checks nothing about the client. Nil values when there is no key.
func nodeTLS(signer *queuereplica.NodeSigner, certRaw []byte, genesis [32]byte, bundles map[string]*queueregistry.Bundle) (*tls.Config, *tlsState, error) {
	if signer == nil || len(certRaw) == 0 {
		return nil, nil, nil
	}
	rc, err := queuereplica.ParseCertificate(certRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("--certificate-file: %w", err)
	}
	leaf, err := queuetls.Leaf(signer.PrivateKey(), rc)
	if err != nil {
		return nil, nil, err
	}
	var set [][32]byte
	seen := map[[32]byte]bool{}
	for _, b := range bundles {
		for _, p := range b.Replicas {
			if !seen[p] {
				seen[p] = true
				set = append(set, p)
			}
		}
	}
	st := &tlsState{set: set}
	st.leaf.Store(&leaf)
	return queuetls.ReloadingServerConfig(st.leaf.Load), st, nil
}
