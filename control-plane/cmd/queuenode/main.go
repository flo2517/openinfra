// Command queuenode runs one queue node (ADR-060 Amendment 2). It is off by
// default: nothing binds unless --enable is passed. It admits each queue from
// an owner's setup bundle, checked against the finalized chain, and serves
// loopback gRPC only.
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
)

// fileLeases maps lease ids to consumer accounts, from a file of
// "lease_id=consumer_hex" lines. Until the lease pallet is read on chain, this
// file is the only source of leases, and the node says so at start-up.
type fileLeases map[uint64][32]byte

func (l fileLeases) Consumer(id uint64) ([32]byte, bool) {
	c, ok := l[id]
	return c, ok
}

func readLeases(path string) (fileLeases, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := fileLeases{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: want lease_id=consumer_hex", path, n)
		}
		id, err := strconv.ParseUint(strings.TrimSpace(k), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: lease id: %w", path, n, err)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(v))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("%s:%d: consumer must be 32 bytes of hex", path, n)
		}
		var c [32]byte
		copy(c[:], raw)
		out[id] = c
	}
	return out, sc.Err()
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
	storeDir := fs.String("store-dir", "", "queue store directory (required)")
	replayDir := fs.String("replay-dir", "", "replay cache directory (required)")
	genesisHex := fs.String("genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	providerHex := fs.String("provider-hex", "", "this node's provider account, 32 bytes hex (required)")
	leasesFile := fs.String("leases-file", "", "lease_id=consumer_hex lines (required until the lease pallet is read)")
	var bundles bundleFlags
	fs.Var(&bundles, "bundle", "an owner's setup bundle file (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*enable {
		return errors.New("the queue node is disabled; pass --enable to start it")
	}
	if *chainRPC == "" || *storeDir == "" || *replayDir == "" || *genesisHex == "" || *providerHex == "" || *leasesFile == "" {
		return errors.New("missing required flags: --chain-rpc, --store-dir, --replay-dir, --genesis-hex, --provider-hex and --leases-file")
	}
	genesis, err := hex32(*genesisHex)
	if err != nil {
		return fmt.Errorf("--genesis-hex: %w", err)
	}
	provider, err := hex32(*providerHex)
	if err != nil {
		return fmt.Errorf("--provider-hex: %w", err)
	}
	leases, err := readLeases(*leasesFile)
	if err != nil {
		return err
	}
	reader := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(*chainRPC), *pallet)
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
	node, err := queuenode.New(queuenode.Config{
		Enabled: true, ListenAddr: *listen, Store: store, Leases: leases,
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Clean(*replayDir),
		Admissions: admissions, Registry: reader,
	})
	if err != nil {
		return err
	}
	if err := node.Start(); err != nil {
		return err
	}
	defer node.Close()
	fmt.Fprintf(out, "queue node serving on %s (leases from %s, which is not the chain)\n", node.Addr(), *leasesFile)
	<-stop
	return nil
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
