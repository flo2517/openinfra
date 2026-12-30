package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// nodeSetup is everything the queue node program starts from. The program fills it from
// its flags and the chain; the tests fill it from files and a fake registry. Both go
// through openNode, so a test exercises the same start-up as the program.
type nodeSetup struct {
	// MaxQueueBytes and MaxTotalBytes are the node's own size settings (see queuenode.Config).
	MaxQueueBytes int64
	MaxTotalBytes int64
	// TLS is the listener's TLS 1.3 configuration (ADR-084 Amendment 3). Required off loopback.
	TLS *tls.Config
	// PublicListen is the --listen-public option (QG123): off by default.
	PublicListen bool
	ListenAddr   string
	StoreDir     string
	StateDir     string // apart from StoreDir: a signing node refuses to share them (QG34)
	ReplayDir    string
	Genesis      [32]byte
	Provider     [32]byte
	NodeKeyFile  string // with CertFile: the node signs its confirmations; empty: unsigned
	CertFile     string
	Registry     queueregistry.Chain
	// AccountKey is the key in force for a consumer account. Nil checks the account bytes.
	AccountKey func(account [32]byte) ([32]byte, error)
	// ProducerKeyRetired reports whether a producer's classic key is no longer in force (QG234). Nil checks nothing.
	ProducerKeyRetired func(ctx context.Context, classic [32]byte) (bool, error)
	// PresentKey reads the key that signs for the account at the finalized head (ADR-049
	// Amendment 6). A signing node uses it to check its certificate (QG73); it never falls back to
	// the account key when the read fails.
	PresentKey func(ctx context.Context, account [32]byte) ([32]byte, error)
	Leases     queuenode.LeaseChecker
	Admissions queuenode.AdmissionStore
	Out        io.Writer
	// Repair is the self-started repair, when the program sets one up (QG56).
	Repair *queuenode.AutoRepair
}

// openNode loads the node key and certificate (both or neither), opens the store, and builds
// the node. It does not start the node: the caller starts it and closes the store.
func openNode(s nodeSetup) (*queuenode.Node, *queuestore.Store, error) {
	if (s.NodeKeyFile == "") != (s.CertFile == "") {
		return nil, nil, errors.New("--node-key-file and --certificate-file go together: pass both to sign confirmations, or neither")
	}
	signing := s.NodeKeyFile != ""
	if signing {
		// QG72: a signing node needs its own state directory. An empty one would clean to "." and
		// start in the working directory, so the refusal is here, not left to the store.
		if s.StateDir == "" {
			return nil, nil, errors.New("--state-dir is required when the node signs (--node-key-file)")
		}
		if filepath.Clean(filepath.Dir(s.NodeKeyFile)) != filepath.Clean(s.StateDir) {
			return nil, nil, errors.New("--node-key-file must sit in --state-dir (QG72)")
		}
		if within(filepath.Clean(s.StateDir), filepath.Clean(s.StoreDir)) || within(filepath.Clean(s.StoreDir), filepath.Clean(s.StateDir)) {
			return nil, nil, errors.New("--state-dir and --store-dir must not contain one another: a copy of the store would bring its tips back (QG72)")
		}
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
		// QG71, QG73: the start checks the certificate's signature under the provider's present key
		// at the finalized head. If the read fails, the node refuses to start and says why.
		if s.PresentKey == nil {
			return nil, nil, errors.New("queue node: no present-key reader for the chain: refusing to start (QG73)")
		}
		presentKey, err := s.PresentKey(context.Background(), s.Provider)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read the provider's present key at the finalized head; refusing to start: %w", err)
		}
		if err := queuereplica.Verify(c, s.Genesis, s.Provider, presentKey, time.Now()); err != nil {
			return nil, nil, fmt.Errorf("--certificate-file: %w", err)
		}
		cert = &c
	} else if s.Out != nil {
		fmt.Fprintln(s.Out, "queue node does not sign its confirmations: no --node-key-file and --certificate-file, so its replies never vote")
	}
	last := uint64(0)
	stateDir := ""
	if s.StateDir != "" {
		stateDir = filepath.Clean(s.StateDir)
	}
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Clean(s.StoreDir), StateDir: stateDir, Now: time.Now,
		// Space is freed only after every consumer on the policy's list acks (Amendment 5). The consumers and
		// the producers come from one read of the admission; a queue not admitted lists nobody.
		Policy: func(queueID []byte) (consumers, producers [][32]byte) {
			a, ok := s.Admissions.Admitted(queueID)
			if !ok || a.Lapsed() {
				// A lapsed admission's reader list is not current: nothing is freed by it.
				return nil, nil
			}
			for _, p := range a.Policy.Producers {
				producers = append(producers, compositesig.ShortID(p))
			}
			return a.Policy.Consumers, producers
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
		Enabled: true, ListenAddr: s.ListenAddr, TLS: s.TLS, PublicListen: s.PublicListen, Store: store, Leases: s.Leases,
		MaxQueueBytes: s.MaxQueueBytes, MaxTotalBytes: s.MaxTotalBytes,
		Genesis: s.Genesis, Provider: s.Provider, ReplayDir: filepath.Clean(s.ReplayDir),
		Admissions: s.Admissions, Registry: s.Registry, Signer: signer, Certificate: cert, AccountKey: s.AccountKey, ProducerKeyRetired: s.ProducerKeyRetired,
		PresentKey: s.PresentKey,
		Repair:     s.Repair,
	})
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	if signing && !store.CaughtUp() && s.Out != nil {
		// QG72: a signing node that is not caught up does not vote, and says so at start.
		fmt.Fprintln(s.Out, "queue node is not caught up: it does not vote until its store is initialised (init-replica)")
	}
	return node, store, nil
}

// within reports whether path is dir or lies under it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// initReplica makes a new replica: it creates the node key in the state directory and marks the
// store caught up, which is what lets the node sign. The provider signs the certificate for the
// printed key offline (agent-cli replica-certificate). The node never creates a key at start (QG70).
func initReplica(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queuenode init-replica", flag.ContinueOnError)
	storeDir := fs.String("store-dir", "", "the queue store directory (required); created if missing")
	stateDir := fs.String("state-dir", "", "the node's state directory, apart from --store-dir (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *storeDir == "" || *stateDir == "" {
		return errors.New("init-replica: --store-dir and --state-dir are required")
	}
	for _, d := range []string{*storeDir, *stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	st, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Clean(*storeDir), StateDir: filepath.Clean(*stateDir), Now: time.Now,
		BlockHeight: func() uint64 { return 0 },
	})
	if err != nil {
		return fmt.Errorf("init-replica: %w", err)
	}
	defer st.Close()
	signer, err := queuenode.InitReplica(st, queuereplica.NodeKeyPath(*stateDir))
	if err != nil {
		return fmt.Errorf("init-replica: %w", err)
	}
	pub := signer.PublicKey()
	fmt.Fprintf(out, "node key: %s\nkey file: %s\n", hex.EncodeToString(pub[:]), queuereplica.NodeKeyPath(*stateDir))
	return nil
}
