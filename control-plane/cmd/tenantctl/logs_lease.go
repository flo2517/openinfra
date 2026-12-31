package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/pkg/tenantlogs"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// The lease reader (`tenantctl logs --lease N`). It works from the tenant's lease record: the nodes
// the grant named, all of them, and the names each node lists under observation/<lease>/. The names
// are the union across the nodes (ADR-068 A2 section 6), and a node that does not answer makes the
// result incomplete. Reading the contents of the names is not wired yet: this step only lists them.

// exitIncomplete is the exit code for an incomplete read under --strict. Codes 3, 4 and 5 are used
// by `logs`; 6 is this reader's (the coordinator's choice, 24 Dec).
const exitIncomplete = 6

// maxListPages bounds the pages read from one node, so a node that keeps answering cannot hold the
// reader forever.
const maxListPages = 1000

// nodeLister is the part of the object store the listing needs. A test gives a fake.
type nodeLister interface {
	ListNamed(ctx context.Context, address tenantobjects.NodeAddress, prefix, startAfter string) (tenantobjects.NamedPage, error)
}

// hasLeaseFlag reports whether the arguments ask for the lease reader. The exact flag is matched, so
// `--lease-id` keeps going to the batch reader.
func hasLeaseFlag(args []string) bool {
	for _, a := range args {
		if a == "--lease" || a == "-lease" || strings.HasPrefix(a, "--lease=") || strings.HasPrefix(a, "-lease=") {
			return true
		}
	}
	return false
}

// listNodeNames pages through one node's names under the lease prefix.
func listNodeNames(ctx context.Context, lister nodeLister, node tenantobjects.NodeAddress, prefix string) ([]string, error) {
	var names []string
	after := ""
	for page := 0; page < maxListPages; page++ {
		p, err := lister.ListNamed(ctx, node, prefix, after)
		if err != nil {
			return nil, err
		}
		for _, o := range p.Objects {
			names = append(names, o.Name)
			after = o.Name
		}
		if !p.More {
			return names, nil
		}
		if len(p.Objects) == 0 {
			return nil, errors.New("the node reports more names but returns none")
		}
	}
	return nil, errors.New("the listing did not end within the page bound")
}

// listLease lists every node of the record. Each node gives a NodeListing: answered or not, and its
// names. A name that fails the grammar refuses the whole listing, before anything is fetched (SG77).
func listLease(ctx context.Context, lister nodeLister, nodes []tenantobjects.NodeAddress, leaseID uint64) ([]tenantlogs.NodeListing, error) {
	prefix := fmt.Sprintf("observation/%d/", leaseID)
	listings := make([]tenantlogs.NodeListing, 0, len(nodes))
	for _, node := range nodes {
		names, err := listNodeNames(ctx, lister, node, prefix)
		if err != nil {
			listings = append(listings, tenantlogs.NodeListing{Node: node.HostPort})
			continue
		}
		for _, name := range names {
			if err := tenantlogs.ValidName(name, leaseID); err != nil {
				return nil, fmt.Errorf("node %s: %w", node.HostPort, err)
			}
		}
		listings = append(listings, tenantlogs.NodeListing{Node: node.HostPort, Answered: true, Names: names})
	}
	return listings, nil
}

// reportLeaseListing prints the union and returns the exit error under --strict when it is
// incomplete. It never prints "no logs": an empty listing is "nothing stored on these nodes".
func reportLeaseListing(out io.Writer, leaseID uint64, nodes int, union tenantlogs.Union, strict bool) error {
	fmt.Fprintf(out, "lease %d: %d node(s) in the record, %d name(s) listed\n", leaseID, nodes, len(union.Names))
	for _, name := range union.Names {
		fmt.Fprintf(out, "  %s\n", name)
	}
	for _, node := range union.Unanswered {
		fmt.Fprintf(out, "node did not answer: %s (names it may hold are not listed)\n", node)
	}
	if msg := tenantlogs.NothingStored(union); msg != "" {
		fmt.Fprintln(out, msg)
	}
	if union.Incomplete {
		fmt.Fprintln(out, "incomplete: a node did not answer")
		if strict || cannotRuleOutCopies(nodes, union) {
			return exitCodeError{code: exitIncomplete, msg: "incomplete listing"}
		}
		if len(union.Names) == 0 {
			// Fewer silent nodes than the write quorum: every name with a quorum of copies is on an answering node.
			fmt.Fprintln(out, "nothing stored on the nodes that answered")
		}
	}
	return nil
}

// cannotRuleOutCopies reports whether an empty listing can hide a copy: no node answered, or at least the
// write quorum did not, since a name is written to WriteQuorum nodes.
func cannotRuleOutCopies(nodes int, union tenantlogs.Union) bool {
	if len(union.Names) != 0 {
		return false
	}
	silent := len(union.Unanswered)
	return silent > 0 && (silent >= tenantobjects.WriteQuorum || silent >= nodes)
}

// leaseLogStreams are the streams `logs --lease` reads when --stream names none. Metrics are read when asked for.
var leaseLogStreams = []observationbatch.Stream{observationbatch.StreamStdout, observationbatch.StreamStderr}

// runLogsLease is `tenantctl logs --lease N`.
func runLogsLease(args []string) error {
	flags := flag.NewFlagSet("tenantctl logs --lease", flag.ContinueOnError)
	leaseID := flags.Uint64("lease", 0, "the lease whose logs to list")
	recordPath := flags.String("record", "", "the tenant's lease record file (written by submit)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list tried in order")
	trustRPC := flags.Bool("trust-rpc", false, "accept an RPC endpoint that is not HTTPS (see checkChainTrust)")
	indexPath := flags.String("index", "", "the tenant's object index")
	rootPath := flags.String("root", "", "the tenant's secrets root file")
	keyPath := flags.String("key", "", "the wallet seed file, for the storage client key")
	strict := flags.Bool("strict", false, "exit 6 when a node did not answer (incomplete); without it, exit 6 also when no name is listed and the silent nodes could hold a copy")
	statementPath := flags.String("statement", "", "the provider's key statement file")
	pinPath := flags.String("pin", "", "the file that pins each provider's key per chain, on first use")
	oldStatements := flags.String("old-statement", "", "key statements the provider signed under earlier key counters, comma-separated")
	keystorePath := flags.String("observation-keystore", "", "the tenant's observation keystore")
	acceptChangedKey := flags.Bool("accept-changed-key", false, "accept a provider key that differs from the pinned one (only after a rotation you expect)")
	raw := flags.Bool("raw", false, "print payload control bytes as they are (default: escaped)")
	streamName := flags.String("stream", "", "read one stream only: stdout, stderr or metrics (default: stdout, then stderr)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *leaseID == 0 || *recordPath == "" || *chainRPC == "" || *indexPath == "" || *rootPath == "" || *keyPath == "" {
		return errors.New("missing required flags: --lease, --record, --chain, --index, --root, --key")
	}
	streams := leaseLogStreams
	if *streamName != "" {
		stream, err := logStream(*streamName)
		if err != nil {
			return err
		}
		streams = []observationbatch.Stream{stream}
	}
	rec, err := tenantlogs.Load(*recordPath)
	if err != nil {
		return err
	}
	if err := rec.Validate(); err != nil {
		return err
	}
	lease, err := rec.Lease()
	if err != nil {
		return err
	}
	if lease.LeaseID != *leaseID {
		return fmt.Errorf("the record is for lease %d, not %d", lease.LeaseID, *leaseID)
	}
	recorded, err := rec.AllNodes()
	if err != nil {
		return err
	}
	if len(recorded) == 0 {
		return errors.New("the record names no storage nodes; give them with the grant copy")
	}
	nodes := make([]tenantobjects.NodeAddress, 0, len(recorded))
	for _, n := range recorded {
		address, err := tenantobjects.ParseNodeAddress(n.Account + "@" + n.HostPort)
		if err != nil {
			return err
		}
		nodes = append(nodes, address)
	}

	sig, err := openLeaseSignatures(context.Background(), leaseKeyInputs{
		chainRPC: *chainRPC, statementPath: *statementPath, pinPath: *pinPath, oldStatements: *oldStatements,
		keystorePath: *keystorePath, trustRPC: *trustRPC, acceptChangedKey: *acceptChangedKey, raw: *raw, strict: *strict,
	}, rec, *leaseID)
	if err != nil {
		return err
	}
	// The statement the signatures were checked under is kept in the record, so the next read needs no file.
	if err := keepStatement(*recordPath, rec, sig.statement); err != nil {
		return err
	}
	store, err := openLeaseStore(*chainRPC, *indexPath, *rootPath, *keyPath, *trustRPC)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// One time budget per node for the listing and the reads together (SG93).
	ctx = withNodeClock(ctx)
	copies, unanswered, listReasons, err := listLeaseCopiesWithReasons(ctx, store, nodes, *leaseID)
	if err != nil {
		return err
	}
	for _, node := range unanswered {
		if why := listReasons[node]; why != "" {
			fmt.Fprintf(os.Stdout, "refused: listing of %s: %s\n", node, why)
		}
	}
	// The newest heads only are downloaded (SG112); the batches are all read.
	saved, err := savedHeadHeights(*pinPath, sig.genesis, sig.leaseID)
	if err != nil {
		return err
	}
	// The listing names every copy the nodes returned; only the newest heads are downloaded (SG112).
	listed := copies
	copies = selectHeadCopies(copies, headReadLimit, saved)
	contents, err := fetchCheckedContents(ctx, store, batchCopies(copies), sig.accept)
	if err != nil {
		return err
	}
	reportLeaseContents(os.Stdout, contents)
	incomplete, streamErr := sig.checkStreams(contents, unanswered, streams...)
	if streamErr != nil {
		return streamErr
	}
	union := tenantlogs.Merge(listingsFromCopies(nodes, listed, unanswered))
	if err := reportLeaseListing(os.Stdout, *leaseID, len(nodes), union, *strict); err != nil {
		return err
	}
	reasons := append(append([]string(nil), contents.incompleteReasons()...), incomplete...)
	if sig.absent {
		reasons = append(reasons, fmt.Sprintf("the chain has no lease %d: the record was read alone", sig.leaseID))
	}
	if union.Incomplete {
		reasons = append([]string{"a node did not answer"}, reasons...)
	}
	return leaseExit(os.Stdout, *strict, reasons)
}

// openLeaseStore builds the object store the listing reads through, with the same settings as the
// batch reader.
func openLeaseStore(chainRPC, indexPath, rootPath, keyPath string, trustRPC bool) (*tenantobjects.Store, error) {
	seed, err := loadWalletSeed(keyPath)
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	root, err := loadTenantRoot(rootPath)
	if err != nil {
		return nil, err
	}
	endpoints := strings.Split(chainRPC, ",")
	if err := checkChainTrust(endpoints, trustRPC, os.Stderr); err != nil {
		return nil, err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	return tenantobjects.Open(tenantobjects.Config{
		IndexPath: indexPath,
		Root:      root,
		Key:       key,
		Keys:      tenantobjects.Registry{RPC: rpc},
	})
}

// listingsFromCopies turns the copies of each node into the listing the union report takes: a node
// that did not answer has none, and a node that answered lists the names it gave.
func listingsFromCopies(nodes []tenantobjects.NodeAddress, copies []leaseCopy, unanswered []string) []tenantlogs.NodeListing {
	silent := map[string]bool{}
	for _, node := range unanswered {
		silent[node] = true
	}
	var listings []tenantlogs.NodeListing
	for _, node := range nodes {
		if silent[node.HostPort] {
			listings = append(listings, tenantlogs.NodeListing{Node: node.HostPort})
			continue
		}
		listing := tenantlogs.NodeListing{Node: node.HostPort, Answered: true}
		for _, c := range copies {
			if c.Node == node.HostPort {
				listing.Names = append(listing.Names, c.Name)
			}
		}
		listings = append(listings, listing)
	}
	return listings
}

// keepStatement keeps the key statement the check verified, in the record. A statement whose counter the record
// already holds is kept once: the same key is nothing to write, another key under that counter is refused (the
// pin has decided that already). A new counter is appended, as a rotation is; no flag is asked for it.
func keepStatement(recordPath string, rec tenantlogs.Record, v verifiedStatement) error {
	kept, err := rec.StatementBodies()
	if err != nil {
		return err
	}
	key := hex.EncodeToString(v.Key)
	for _, k := range kept {
		if k.Counter != v.Counter {
			continue
		}
		if k.Key != key {
			return fmt.Errorf("the record holds another key for counter %d: refused, no read made", v.Counter)
		}
		return nil
	}
	// A counter below the record's highest is refused even when the pin file is gone: a node that is
	// behind, or lies, could otherwise hand back an older statement and be believed.
	for _, k := range kept {
		if v.Counter < k.Counter {
			return fmt.Errorf("the record already holds counter %d, a statement of counter %d is refused: no read made", k.Counter, v.Counter)
		}
	}
	entry, err := tenantlogs.NewEntry(tenantlogs.KindStatement, tenantlogs.StatementBody{
		Counter:   v.Counter,
		Key:       key,
		Statement: base64.StdEncoding.EncodeToString(v.Raw),
	})
	if err != nil {
		return err
	}
	if err := tenantlogs.Append(recordPath, entry); err != nil {
		return fmt.Errorf("keep the statement in %s: %w", recordPath, err)
	}
	return nil
}
