// Command queuenode runs one queue node (ADR-060 Amendment 2). It is off by
// default: nothing binds unless --enable is passed. It admits each queue from
// an owner's setup bundle, checked against the finalized chain, reads leases
// from the finalized chain, and serves loopback gRPC only.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/openinfra/network/internal/queuereplica"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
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

// accountKeyInForce reads Keys::CurrentKey at the finalized head: the key that signs for an account after a
// rotation, or the account itself when it has never rotated. A value that is not 32 bytes is an error.
// producerKeyRetired reads, at the finalized head, whether a producer's classic key has been rotated out. A key
// that was retired is in Keys::RetiredKeys (a rotation after the first one records it there). The first key of an
// account and a rotated-in key are found through Keys::IdentityOfKey, and their account's key in force then decides.
func producerKeyRetired(reader *queueregistry.ChainReader, inForce func(account [32]byte) ([32]byte, error)) func(ctx context.Context, classic [32]byte) (bool, error) {
	return func(_ context.Context, classic [32]byte) (bool, error) {
		_, retired, err := reader.StorageAtFinalized(blockchainbridge.MapStorageKey("Keys", "RetiredKeys", classic[:]))
		if err != nil {
			return false, err
		}
		if retired {
			return true, nil
		}
		raw, found, err := reader.StorageAtFinalized(blockchainbridge.MapStorageKey("Keys", "IdentityOfKey", classic[:]))
		if err != nil {
			return false, err
		}
		identity := classic
		if found {
			if len(raw) != 32 {
				return false, fmt.Errorf("Keys.IdentityOfKey is %d bytes, want 32", len(raw))
			}
			copy(identity[:], raw)
		}
		present, err := inForce(identity)
		if err != nil {
			return false, err
		}
		return present != classic, nil
	}
}

func accountKeyInForce(reader *queueregistry.ChainReader) func(account [32]byte) ([32]byte, error) {
	return func(account [32]byte) ([32]byte, error) {
		raw, found, err := reader.StorageAtFinalized(blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]))
		if err != nil {
			return [32]byte{}, err
		}
		if !found {
			return account, nil
		}
		if len(raw) != 32 {
			return [32]byte{}, fmt.Errorf("Keys.CurrentKey is %d bytes, want 32", len(raw))
		}
		var key [32]byte
		copy(key[:], raw)
		return key, nil
	}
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
	listenPublic := fs.Bool("listen-public", false, "allow --listen beyond loopback, over TLS only (off by default; its limits and load test come first, ADR-084 Amendment 3)")
	chainRPC := fs.String("chain-rpc", "", "the chain's JSON-RPC URL (required)")
	pallet := fs.String("pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	behindEvery := fs.Duration("behind-check-every", behindCheckEvery, "how often each queue asks its peers whether a quorum is ahead of this replica; a test shortens it")
	sweepEvery := fs.Duration("sweep-every", time.Minute, "how often to free acked segments past retention; 0 turns the sweep off")
	maxQueueBytes := fs.Int64("max-queue-bytes", 1<<30, "the most this node accepts for one queue; a queue whose owner states more is refused at admission")
	maxTotalBytes := fs.Int64("max-total-bytes", 8<<30, "the most this node accepts for all queues together, counting what it has promised")
	storeDir := fs.String("store-dir", "", "queue store directory (required)")
	stateDir := fs.String("state-dir", "", "the node's state directory, apart from --store-dir (required when signing)")
	replayDir := fs.String("replay-dir", "", "replay cache directory (required)")
	genesisHex := fs.String("genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	providerHex := fs.String("provider-hex", "", "this node's provider account, 32 bytes hex (required)")
	nodeKeyFile := fs.String("node-key-file", "", "the node's signing key file (0600); with --certificate-file, the node signs its confirmations")
	certFile := fs.String("certificate-file", "", "the replica certificate for the node key, written by agent-cli replica-certificate")
	var bundles bundleFlags
	fs.Var(&bundles, "bundle", "an owner's setup bundle file (repeatable)")
	var peers bundleFlags
	fs.Var(&peers, "repair-peer", "a replica to repair from: provider_hex=host:port (repeatable); with the node key and certificate, the node repairs itself")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// QG102, QG121: a node holds the store folder's lock while it runs, whether or not it signs, so a repair
	// cannot open the same store. A signing node also holds its state folder's lock.
	if *storeDir != "" {
		if err := os.MkdirAll(*storeDir, 0o700); err != nil {
			return err
		}
		storeLock, err := lockStateDir(*storeDir)
		if err != nil {
			return err
		}
		defer storeLock.Close()
	}
	if *stateDir != "" {
		lock, err := lockStateDir(*stateDir)
		if err != nil {
			return err
		}
		defer lock.Close()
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
	bundleByQueue, err := admitBundles(reader, admissions, bundles, height, out)
	if err != nil {
		return err
	}

	presentKey, err := presentKeyReader(*chainRPC)
	if err != nil {
		return err
	}
	// The self-started repair (QG56): it needs the node key, the certificate and at least one peer.
	var auto *queuenode.AutoRepair
	var wiring *repairWiring
	// ADR-084 Amendment 3: the node's TLS material, from its key and replica certificate. A listener off
	// loopback is refused without it (node.New), and a peer off loopback is dialed with it.
	// The certificate file's stamp is taken before its first read, so a replacement during the start is taken
	// at the next round and not counted as loaded.
	var certStart fileStamp
	if *certFile != "" {
		if certStart, err = certFileStamp(*certFile); err != nil {
			return err
		}
	}
	signerAll, certAll, err := loadWiringFiles(*nodeKeyFile, *certFile)
	if err != nil {
		return err
	}
	tlsServer, tlsSt, err := nodeTLS(signerAll, certAll, genesis, bundleByQueue)
	if err != nil {
		return err
	}
	if len(peers) > 0 {
		peerAddrs, err := parsePeers(peers)
		if err != nil {
			return err
		}
		signer, certRaw := signerAll, certAll
		if signer == nil {
			return errors.New("--repair-peer needs --node-key-file and --certificate-file: the repair is signed by the node key")
		}
		wiring = &repairWiring{genesis: genesis, provider: provider, signer: signer, certRaw: certRaw,
			bundles: bundleByQueue, peerAddrs: peerAddrs, presentKey: presentKey,
			head: reader.FinalizedHeight, clients: map[[32]byte]*queuenode.GRPCPeer{},
			tls: tlsSt}
		auto = &queuenode.AutoRepair{Log: func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }}
		auto.Repairer = func(queueID []byte, producer [32]byte) (*queuenode.Repairer, error) {
			return wiring.repairer(auto.Store, queueID, producer)
		}
	}
	node, store, err := openNode(nodeSetup{
		PresentKey: presentKey, AccountKey: accountKeyInForce(reader), TLS: tlsServer, PublicListen: *listenPublic,
		ProducerKeyRetired: producerKeyRetired(reader, accountKeyInForce(reader)),
		ListenAddr:         *listen, StoreDir: *storeDir, StateDir: *stateDir, ReplayDir: *replayDir,
		Genesis: genesis, Provider: provider, NodeKeyFile: *nodeKeyFile, CertFile: *certFile,
		Registry: reader, Leases: leases, Admissions: admissions, Out: out, Repair: auto,
		MaxQueueBytes: *maxQueueBytes, MaxTotalBytes: *maxTotalBytes,
	})
	if err != nil {
		return err
	}
	defer store.Close()
	// The node promises each queue its owner's size before it serves anything: a queue that does not fit is a
	// refusal at start, named, not a queue that fails later in the middle of its life.
	// A queue that does not fit is not served, and the others are: it is named in the log and left out of the
	// repair and the behind check. A queue this node already holds entries for stays open for reads and
	// acknowledgements, and refuses new entries, when the settings were lowered.
	for _, qhex := range startOrder(bundleByQueue, store.QueueBytes) {
		b := bundleByQueue[qhex]
		store.SetQueueProducers(b.QueueID, len(b.Policy.Producers))
		store.SetQueueRetentionDays(b.QueueID, b.Policy.RetentionDays)
		closed, err := node.ReserveQueueAt(b.QueueID, b.Policy.MaxBytes)
		if err != nil {
			fmt.Fprintf(out, "queue %s is not served by this node: %v\n", qhex, err)
			delete(bundleByQueue, qhex)
			continue
		}
		if closed {
			fmt.Fprintf(out, "queue %s is over this node's settings: reads and acks continue, new entries are refused\n", qhex)
		}
	}
	if err := node.Start(); err != nil {
		return err
	}
	defer node.Close()
	fmt.Fprintf(out, "queue node serving on %s (leases read from the finalized chain)\n", node.Addr())
	behindOn, err := behindEnabled(*behindEvery)
	if err != nil {
		return fmt.Errorf("--behind-check-every: %w", err)
	}
	if auto != nil {
		auto.Store = store
		fmt.Fprintf(out, "self-started repair on: %d peer(s), replica sets from the bundles\n", len(peers))
		go repairLoop(auto, stop)
		if wiring != nil && behindOn {
			go behindCheck(auto, store, wiring, bundleByQueue, *behindEvery, out, stop)
		}
		// A restarted replica may be behind with no append to refuse. Ask for one round of sequences past
		// its tip: the repair walks the chain until a sequence no quorum holds, which ends it (ErrNotHeld).
		for _, b := range bundleByQueue {
			for _, pub := range b.Policy.Producers {
				id := compositesig.ShortID(pub)
				auto.NoteOpen(b.QueueID, id, store.Tip(b.QueueID, id)+queuenode.RepairRoundEntries)
			}
		}
	}
	if *sweepEvery > 0 {
		current := func() error { return refreshAdmissions(reader, admissions, bundleByQueue) }
		go sweepLoop(store, current, *sweepEvery, out, stop)
	}
	if tlsSt != nil && signerAll != nil {
		// a renewal gets the start's check, under the provider's present key at the finalized head.
		verify := func(c queuereplica.Certificate) error {
			pk, err := presentKey(context.Background(), provider)
			if err != nil {
				return fmt.Errorf("%w: %v", errKeyUnread, err)
			}
			return queuereplica.Verify(c, genesis, provider, pk, time.Now())
		}
		rl := &certReloader{path: *certFile, signer: signerAll, node: node, wiring: wiring, tls: tlsSt,
			logf:   func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) },
			verify: verify}
		rl.markLoadedAt(certStart)
		go certReloadLoop(rl, certReloadEvery, stop)
	}
	select {
	case <-stop:
	case err := <-node.Failed():
		// The listener failed for good: stop with an error, so a supervisor sees the process end and restarts it.
		return fmt.Errorf("the node stopped serving: %w", err)
	}
	return nil
}

// admitBundles admits each bundle against the chain and returns the admitted ones by queue id. A bundle that does
// not parse or that the chain refuses is named and left out, and the other queues are served. A chain that
// cannot be read refuses nothing for good, so it stops the start, as before: a queue must not stay out until the next
// restart because of one failed read.
func admitBundles(chain queueregistry.Chain, admissions *queueregistry.Store, paths []string, height uint64,
	out io.Writer) (map[string]*queueregistry.Bundle, error) {
	byQueue := map[string]*queueregistry.Bundle{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		b, err := queueregistry.ParseBundle(raw)
		if err != nil {
			fmt.Fprintf(out, "%s is not served by this node: %v\n", path, err)
			continue
		}
		a, err := admissions.Install(chain, b)
		if errors.Is(err, queueregistry.ErrChainUnreadable) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if err != nil {
			fmt.Fprintf(out, "queue %x (%s) is not served by this node: refused: %v\n", b.QueueID, path, err)
			continue
		}
		byQueue[hex.EncodeToString(b.QueueID)] = b
		fmt.Fprintf(out, "admitted queue %x at version %d (finalized height %d)\n", a.QueueID, a.Version, height)
	}
	if len(byQueue) == 0 {
		return nil, errors.New("no owner bundle was admitted: the node admits nothing without one (pass --bundle)")
	}
	return byQueue, nil
}

// refreshAdmissions re-checks every admitted queue against the chain, as a request does. A queue the chain has moved
// past lapses here and is not an error; only a chain that cannot be read is.
func refreshAdmissions(chain queueregistry.Chain, admissions *queueregistry.Store, byQueue map[string]*queueregistry.Bundle) error {
	for _, b := range byQueue {
		a, ok := admissions.Admitted(b.QueueID)
		if !ok {
			continue
		}
		if err := a.Current(chain); err != nil && !a.Lapsed() {
			return err
		}
	}
	return nil
}

// repairLoop runs the self-started repair until stop closes (QG56).
func repairLoop(auto *queuenode.AutoRepair, stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-stop; cancel() }()
	t := time.NewTicker(repairLoopEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			auto.Step(ctx)
		}
	}
}

// sweepLoop frees acked segments past retention on a timer and reports each
// pass that freed something, with the running total. Without a consumer list
// Sweep frees nothing, so the loop is harmless on a node with no policy. current re-checks the admissions first
// : a node that gets no request would otherwise free by a reader list the chain has moved past. A pass
// whose check cannot read the chain frees nothing.
func sweepLoop(store *queuestore.Store, current func() error, every time.Duration, out io.Writer, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := current(); err != nil {
				fmt.Fprintf(out, "sweep: nothing is freed this time: %v\n", err)
				continue
			}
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
	if len(os.Args) > 1 && os.Args[1] == "init-replica" {
		if err := initReplica(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "queuenode:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "repair" {
		if err := runRepair(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "queuenode:", err)
			if errors.Is(err, errForkFound) {
				os.Exit(exitFork)
			}
			os.Exit(1)
		}
		return
	}
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()
	if err := run(os.Args[1:], os.Stdout, stop); err != nil {
		fmt.Fprintln(os.Stderr, "queuenode:", err)
		os.Exit(1)
	}
}

// presentKeyReader reads the provider's present key at the finalized head from the chain's own
// RPC (ADR-049 Amendment 6), through the same read-only registrar the tenant commands use.
func presentKeyReader(chainURL string) (func(context.Context, [32]byte) ([32]byte, error), error) {
	rpc, err := blockchainbridge.NewRPCClient(chainURL, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("--chain-rpc: %w", err)
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, account [32]byte) ([32]byte, error) {
		head, err := reg.ReadHead(ctx)
		if err != nil {
			return [32]byte{}, err
		}
		return reg.PresentKeyAt(ctx, head, account)
	}, nil
}
