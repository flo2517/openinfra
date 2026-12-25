package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
)

// errForkFound is returned by runRepair when the quorum holds a different entry: the command prints
// both entries, exits with exitFork, and chooses nothing.
var errForkFound = errors.New("fork found: both entries are kept on disk; nothing was chosen")

// Exit codes of "queuenode repair": 0 repaired, 1 any other error, exitFork a fork found.
const exitFork = 3

const repairHelp = `queuenode repair: repair one chain once from its peers, over the signed routes.

Exit codes:
  0       repaired; the sequences held are printed
  1       any other error (flags, chain unreadable, a sequence no quorum holds, a peer that cannot answer)
  3       a fork: the quorum holds a different entry than this store. Both entries are kept on disk,
          both hashes and both signatures are printed, and nothing is chosen. Resolve it with the owner.

Flags are those of the node, plus --queue-id-hex, --producer-hex, --from and --to. Stop the node first:
the command opens the same store.
`

// runRepair repairs one chain once, from the peers, over the same signed routes the node uses. The
// node must be stopped: it opens the same store. It prints what it stored, or the fork.
//
//	queuenode repair --chain-rpc URL --store-dir DIR --genesis-hex H --provider-hex P \
//	  --node-key-file F --certificate-file C --bundle B... --repair-peer provider=addr... \
//	  --queue-id-hex Q --producer-hex K --from N --to M
func runRepair(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queuenode repair", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, repairHelp); fs.PrintDefaults() }
	chainRPC := fs.String("chain-rpc", "", "the chain's JSON-RPC URL (required)")
	pallet := fs.String("pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	storeDir := fs.String("store-dir", "", "queue store directory (required)")
	stateDir := fs.String("state-dir", "", "the node's state directory (required when signing)")
	genesisHex := fs.String("genesis-hex", "", "chain genesis hash, 32 bytes hex (required)")
	providerHex := fs.String("provider-hex", "", "this node's provider account, 32 bytes hex (required)")
	nodeKeyFile := fs.String("node-key-file", "", "the node's signing key file (required)")
	certFile := fs.String("certificate-file", "", "the replica certificate (required)")
	queueHex := fs.String("queue-id-hex", "", "the queue, 32 bytes hex (required)")
	producerHex := fs.String("producer-hex", "", "the producer's short id, 32 bytes hex (required)")
	from := fs.Uint64("from", 1, "first sequence to repair")
	to := fs.Uint64("to", 0, "last sequence to repair (required)")
	var bundles bundleFlags
	fs.Var(&bundles, "bundle", "the owner's setup bundle file (repeatable, required)")
	var peers bundleFlags
	fs.Var(&peers, "repair-peer", "a replica to repair from: provider_hex=host:port (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// QG102: every option is required, the state directory included. Without it the store would open
	// with its tips in the wrong place and could mark a healthy replica lost.
	if *chainRPC == "" || *storeDir == "" || *stateDir == "" || *genesisHex == "" || *providerHex == "" || *nodeKeyFile == "" ||
		*certFile == "" || *queueHex == "" || *producerHex == "" || *to == 0 || len(bundles) == 0 || len(peers) == 0 {
		return errors.New("missing required flags for repair (see the usage in the command's comment)")
	}
	// QG102: both directories must already exist. A mistyped path would otherwise open a new, empty store
	// beside a state directory that holds a caught-up marker, and that marks the replica lost for good.
	for _, dir := range []string{*storeDir, *stateDir} {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return fmt.Errorf("repair: %s must be an existing directory: refusing rather than creating a store", dir)
		}
	}
	lock, err := lockStateDir(*stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	// QG102: the store folder is locked as well, so a running node is noticed whichever folder is given.
	storeLock, err := lockStateDir(*storeDir)
	if err != nil {
		return err
	}
	defer storeLock.Close()
	genesis, err := hex32(*genesisHex)
	if err != nil {
		return fmt.Errorf("--genesis-hex: %w", err)
	}
	provider, err := hex32(*providerHex)
	if err != nil {
		return fmt.Errorf("--provider-hex: %w", err)
	}
	queueID, err := hex.DecodeString(*queueHex)
	if err != nil || len(queueID) != 32 {
		return errors.New("--queue-id-hex must be 32 bytes")
	}
	producer, err := hex32(*producerHex)
	if err != nil {
		return fmt.Errorf("--producer-hex: %w", err)
	}
	reader := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(*chainRPC), *pallet)
	height, err := reader.FinalizedHeight()
	if err != nil {
		return fmt.Errorf("the chain cannot be read; refusing: %w", err)
	}
	// Each bundle is checked against the chain, as the node checks it at start.
	admissions := queueregistry.NewStore()
	byQueue := map[string]*queueregistry.Bundle{}
	for _, path := range bundles {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b, err := queueregistry.ParseBundle(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if _, err := admissions.Install(reader, b); err != nil {
			return fmt.Errorf("%s: refused: %w", path, err)
		}
		byQueue[hex.EncodeToString(b.QueueID)] = b
	}
	peerAddrs, err := parsePeers(peers)
	if err != nil {
		return err
	}
	signer, certRaw, err := loadWiringFiles(*nodeKeyFile, *certFile)
	if err != nil {
		return err
	}
	presentKey, err := presentKeyReader(*chainRPC)
	if err != nil {
		return err
	}
	store, err := queuestore.Open(queuestore.Config{Enabled: true, Dir: *storeDir, StateDir: *stateDir,
		Now: time.Now, BlockHeight: func() uint64 { return height }})
	if err != nil {
		return err
	}
	defer store.Close()
	_, tlsLeaf, tlsSet, err := nodeTLS(signer, certRaw, genesis, byQueue, presentKey)
	if err != nil {
		return err
	}
	wiring := &repairWiring{genesis: genesis, provider: provider, signer: signer, certRaw: certRaw,
		bundles: byQueue, peerAddrs: peerAddrs, presentKey: presentKey,
		head: reader.FinalizedHeight, clients: map[[32]byte]*queuenode.GRPCPeer{},
		tlsLeaf: tlsLeaf, tlsSet: tlsSet}
	r, err := wiring.repairer(store, queueID, producer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), queuenode.RepairPeerTimeout*time.Duration(*to-*from+1))
	defer cancel()
	rep, err := r.Repair(ctx, queueID, producer, *from, *to)
	var fork queuenode.ErrRepairFork
	switch {
	case err == nil:
		fmt.Fprintf(out, "repaired sequences %d to %d: %d stored, last held %d\n", rep.From, rep.To, rep.Stored, rep.Last)
		return nil
	case errors.As(err, &fork):
		fmt.Fprintf(out, "FORK at sequence %d\n", fork.Sequence)
		fmt.Fprintf(out, "  local entry  hash %x\n  local entry  signature %x\n", fork.LocalHash, fork.LocalSignature)
		fmt.Fprintf(out, "  quorum entry hash %x\n  quorum entry signature %x\n", fork.QuorumHash, fork.QuorumSignature)
		fmt.Fprintln(out, "both entries are kept on disk; nothing was chosen")
		return errForkFound
	case errors.Is(err, queuenode.ErrNotHeld):
		fmt.Fprintf(out, "stopped: %v\n", err)
		return err
	default:
		return err
	}
}
