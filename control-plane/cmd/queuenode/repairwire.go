package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// repairWiring is what a repairer needs from the program: the replica sets from the owners'
// bundles, the peers' addresses, this node's key and certificate, and the present-key reader.
type repairWiring struct {
	genesis    [32]byte
	provider   [32]byte
	signer     *queuereplica.NodeSigner
	certRaw    []byte
	bundles    map[string]*queueregistry.Bundle // by queue id, hex
	peerAddrs  map[[32]byte]string              // provider -> address
	presentKey func(ctx context.Context, account [32]byte) ([32]byte, error)
	head       func() (uint64, error)
	clients    map[[32]byte]*queuenode.GRPCPeer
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
		// QG104: until TLS is in (ADR-084 amendment 3), a peer must be on a local address.
		if !localAddress(addr) {
			return nil, fmt.Errorf("--repair-peer %q: the address is not local; repair over the network waits for TLS (ADR-084 amendment 3)", v)
		}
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
	if w.signer == nil || len(w.certRaw) == 0 {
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
		CallerCert: w.certRaw,
	}, nil
}

// client returns the (cached) signed client for one peer.
func (w *repairWiring) client(p [32]byte, addr string) (*queuenode.GRPCPeer, error) {
	if c, ok := w.clients[p]; ok {
		return c, nil
	}
	c, err := queuenode.DialGRPCPeer(addr, p, w.signer.PrivateKey(), w.genesis)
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
