// Command queuenode runs one queue node (ADR-060 Amendment 2). It is off by
// default: nothing binds unless --enable is passed. It admits each queue from
// an owner's setup bundle, checked against the finalized chain, reads leases
// from the finalized chain, and serves loopback gRPC only.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// leaseStateActive is the Active state byte of pallet_lease (see the bridge's
// registrar: leaseStateActive = 1).
const leaseStateActive = 1

// chainLeases answers LeaseChecker from pallet_lease::Leases at the finalized
// head. A lease is usable only when all of these hold, and otherwise the node
// refuses: the record is the 105-byte form, it names this provider, its state
// is Active, and the finalized height has not reached its end block. The
// consumer is bytes 32..64. A missing lease or any failed read refuses too.
type chainLeases struct {
	reader   *queueregistry.ChainReader
	provider [32]byte
}

func (l chainLeases) Consumer(id uint64) ([32]byte, bool) {
	var out [32]byte
	raw, found, err := l.reader.StorageAtFinalized(blockchainbridge.LeaseStorageKey(id))
	if err != nil || !found || len(raw) != 105 {
		return out, false
	}
	var provider [32]byte
	copy(provider[:], raw[0:32])
	if provider != l.provider {
		return out, false
	}
	if raw[104] != leaseStateActive {
		return out, false
	}
	end := binary.LittleEndian.Uint32(raw[100:104])
	height, err := l.reader.FinalizedHeight()
	if err != nil || height >= uint64(end) {
		return out, false
	}
	copy(out[:], raw[32:64])
	return out, true
}

type bundleFlags []string

func (b *bundleFlags) String() string     { return strconv.Itoa(len(*b)) }
func (b *bundleFlags) Set(v string) error { *b = append(*b, v); return nil }

// run starts the node and blocks until stop closes. It returns an error, and
// starts nothing, when the node is not enabled, a bundle is refused, or the
// chain cannot be read.
func run(args []string, out io.Writer, stop <-chan struct{}) error {
	fs := flag.NewFlagSet("queuenode", flag.ContinueOnError)
	enable := fs.Bool("enable", false, "start the node (off by default)")
	listen := fs.String("listen", "127.0.0.1:0", "loopback address to serve on")
	chainRPC := fs.String("chain-rpc", "", "the chain's JSON-RPC URL (required)")
	pallet := fs.String("pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	sweepEvery := fs.Duration("sweep-every", time.Minute, "how often to free acked segments past retention; 0 turns the sweep off")
	storeDir := fs.String("store-dir", "", "queue store directory (required)")
	replayDir := fs.String("replay-dir", "", "replay cache directory (required)")
	genesisHex := fs.String("genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	providerHex := fs.String("provider-hex", "", "this node's provider account, 32 bytes hex (required)")
	nodeKeyFile := fs.String("node-key-file", "", "the node's signing key file (0600); with --certificate-file, the node signs its confirmations")
	certFile := fs.String("certificate-file", "", "the replica certificate for the node key, written by agent-cli replica-certificate")
	var bundles bundleFlags
	fs.Var(&bundles, "bundle", "an owner's setup bundle file (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*enable {
		return errors.New("the queue node is disabled; pass --enable to start it")
	}
	if *chainRPC == "" || *storeDir == "" || *replayDir == "" || *genesisHex == "" || *providerHex == "" {
		return errors.New("missing required flags: --chain-rpc, --store-dir, --replay-dir, --genesis-hex, --provider-hex")
	}
	if (*nodeKeyFile == "") != (*certFile == "") {
		return errors.New("--node-key-file and --certificate-file go together: pass both to sign confirmations, or neither")
	}
	genesis, err := hex32(*genesisHex)
	if err != nil {
		return fmt.Errorf("--genesis-hex: %w", err)
	}
	provider, err := hex32(*providerHex)
	if err != nil {
		return fmt.Errorf("--provider-hex: %w", err)
	}
	reader := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(*chainRPC), *pallet)
	leases := chainLeases{reader: reader, provider: provider}
	// The chain must be readable before anything is admitted or bound.
	height, err := reader.FinalizedHeight()
	if err != nil {
		return fmt.Errorf("the chain cannot be read; refusing to start: %w", err)
	}
	admissions := queueregistry.NewStore()
	for _, path := range bundles {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b, err := queueregistry.ParseBundle(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		a, err := admissions.Install(reader, b)
		if err != nil {
			return fmt.Errorf("%s: refused: %w", path, err)
		}
		fmt.Fprintf(out, "admitted queue %s at version %d (finalized height %d)\n", hex.EncodeToString(a.QueueID), a.Version, height)
	}
	if len(bundles) == 0 {
		return errors.New("no owner bundle: the node admits nothing without one (pass --bundle)")
	}

	last := height
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Clean(*storeDir), Now: time.Now,
		// Space is freed only after every consumer on the policy's list acks (Amendment 5).
		Consumers: func(queueID []byte) [][32]byte {
			a, ok := admissions.Admitted(queueID)
			if !ok {
				return nil
			}
			return a.Policy.Consumers
		},
		BlockHeight: func() uint64 {
			if h, err := reader.FinalizedHeight(); err == nil {
				last = h
			}
			return last
		},
	})
	if err != nil {
		return err
	}
	defer store.Close()
	var signer *queuereplica.NodeSigner
	var cert *queuereplica.Certificate
	if *nodeKeyFile != "" {
		signer, err = queuereplica.LoadNodeKey(*nodeKeyFile)
		if err != nil {
			return fmt.Errorf("--node-key-file: %w", err)
		}
		raw, err := os.ReadFile(*certFile)
		if err != nil {
			return fmt.Errorf("--certificate-file: %w", err)
		}
		c, err := queuereplica.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("--certificate-file: %w", err)
		}
		cert = &c
	} else {
		fmt.Fprintln(out, "queue node does not sign its confirmations: no --node-key-file and --certificate-file, so its replies never vote")
	}
	node, err := queuenode.New(queuenode.Config{
		Enabled: true, ListenAddr: *listen, Store: store, Leases: leases,
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Clean(*replayDir),
		Admissions: admissions, Registry: reader, Signer: signer, Certificate: cert,
	})
	if err != nil {
		return err
	}
	if err := node.Start(); err != nil {
		return err
	}
	defer node.Close()
	fmt.Fprintf(out, "queue node serving on %s (leases read from the finalized chain)\n", node.Addr())
	if *sweepEvery > 0 {
		go sweepLoop(store, *sweepEvery, out, stop)
	}
	<-stop
	return nil
}

// sweepLoop frees acked segments past retention on a timer and reports each
// pass that freed something, with the running total. Without a consumer list
// Sweep frees nothing, so the loop is harmless on a node with no policy.
func sweepLoop(store *queuestore.Store, every time.Duration, out io.Writer, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			n, err := store.Sweep()
			if err != nil {
				fmt.Fprintf(out, "sweep: %v\n", err)
				continue
			}
			if n > 0 {
				fmt.Fprintf(out, "sweep: freed %d segments (total %d)\n", n, store.FreedSegments())
			}
		}
	}
}

func hex32(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, errors.New("want 32 bytes of hex")
	}
	copy(out[:], raw)
	return out, nil
}

func main() {
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()
	if err := run(os.Args[1:], os.Stdout, stop); err != nil {
		fmt.Fprintln(os.Stderr, "queuenode:", err)
		os.Exit(1)
	}
}
