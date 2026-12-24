package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// nodeSetup is everything the queue node program starts from. The program fills it from
// its flags and the chain; the tests fill it from files and a fake registry. Both go
// through openNode, so a test exercises the same start-up as the program.
type nodeSetup struct {
	ListenAddr  string
	StoreDir    string
	StateDir    string // apart from StoreDir: a signing node refuses to share them (QG34)
	ReplayDir   string
	Genesis     [32]byte
	Provider    [32]byte
	NodeKeyFile string // with CertFile: the node signs its confirmations; empty: unsigned
	CertFile    string
	Registry    queueregistry.Chain
	Leases      queuenode.LeaseChecker
	Admissions  queuenode.AdmissionStore
	Out         io.Writer
}

// openNode loads the node key and certificate (both or neither), opens the store, and builds
// the node. It does not start the node: the caller starts it and closes the store.
func openNode(s nodeSetup) (*queuenode.Node, *queuestore.Store, error) {
	if (s.NodeKeyFile == "") != (s.CertFile == "") {
		return nil, nil, errors.New("--node-key-file and --certificate-file go together: pass both to sign confirmations, or neither")
	}
	var signer *queuereplica.NodeSigner
	var cert *queuereplica.Certificate
	if s.NodeKeyFile != "" {
		var err error
		signer, err = queuereplica.LoadNodeKey(s.NodeKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("--node-key-file: %w", err)
		}
		raw, err := os.ReadFile(s.CertFile)
		if err != nil {
			return nil, nil, fmt.Errorf("--certificate-file: %w", err)
		}
		c, err := queuereplica.ParseCertificate(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("--certificate-file: %w", err)
		}
		// QG71: the start checks the certificate's signature, not only its dates and names. The
		// key is the provider's account key (its ed25519 part); a rotated present key is checked by
		// the producer against the chain, not here.
		if err := queuereplica.Verify(c, s.Genesis, s.Provider, s.Provider, time.Now()); err != nil {
			return nil, nil, fmt.Errorf("--certificate-file: %w", err)
		}
		cert = &c
	} else if s.Out != nil {
		fmt.Fprintln(s.Out, "queue node does not sign its confirmations: no --node-key-file and --certificate-file, so its replies never vote")
	}
	last := uint64(0)
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Clean(s.StoreDir), StateDir: filepath.Clean(s.StateDir), Now: time.Now,
		// Space is freed only after every consumer on the policy's list acks (Amendment 5).
		Consumers: func(queueID []byte) [][32]byte {
			a, ok := s.Admissions.Admitted(queueID)
			if !ok {
				return nil
			}
			return a.Policy.Consumers
		},
		BlockHeight: func() uint64 {
			if h, err := s.Registry.FinalizedHeight(); err == nil {
				last = h
			}
			return last
		},
	})
	if err != nil {
		return nil, nil, err
	}
	node, err := queuenode.New(queuenode.Config{
		Enabled: true, ListenAddr: s.ListenAddr, Store: store, Leases: s.Leases,
		Genesis: s.Genesis, Provider: s.Provider, ReplayDir: filepath.Clean(s.ReplayDir),
		Admissions: s.Admissions, Registry: s.Registry, Signer: signer, Certificate: cert,
	})
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	return node, store, nil
}

// initReplica creates the node key in the state directory and prints its public key.
// The provider signs the certificate for this key offline (agent-cli replica-certificate);
// the node never creates a key at start (QG70).
func initReplica(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queuenode init-replica", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "the node's state directory (required); created if missing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *stateDir == "" {
		return errors.New("init-replica: --state-dir is required")
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return err
	}
	signer, err := queuereplica.InitNodeKey(queuereplica.NodeKeyPath(*stateDir))
	if err != nil {
		return fmt.Errorf("init-replica: %w", err)
	}
	pub := signer.PublicKey()
	fmt.Fprintf(out, "node key: %s\nkey file: %s\n", hex.EncodeToString(pub[:]), queuereplica.NodeKeyPath(*stateDir))
	return nil
}
