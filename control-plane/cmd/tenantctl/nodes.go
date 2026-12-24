package main

// ADR-068 Amendment 3, the tenant's side: `object nodes` finds the storage
// nodes that published where they are and would take this tenant, and `repair`
// follows a holder that moved. Both only where the tenant names mailboxes.

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/networkvalidator"
	"github.com/openinfra/network/internal/storagedirectory"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const (
	// maxAskedNodes bounds the addresses one run contacts: a provider can
	// sign anyone's.
	maxAskedNodes = 256
	askedAtOnce   = 16
	askTimeout    = 5 * time.Second
)

func (f *objectFlags) directoryFlags(flags *flag.FlagSet) {
	flags.StringVar(&f.mailboxes, "mailboxes", "", "`nodes`, `repair`: the mailboxes to ask for storage records, comma-separated; they replace the chain spec's list")
	flags.StringVar(&f.mailboxCA, "mailbox-ca", "", "the PEM certificate that signs each https mailbox of --mailboxes: one file, or one per mailbox in order")
	flags.StringVar(&f.chainSpec, "chain-spec", "", "`nodes`, `repair`: a chain spec file, for the network's published mailbox list")
	flags.BoolVar(&f.allowHTTP, "allow-http-mailboxes", false, "development: accept plain http mailboxes")
	flags.BoolVar(&f.allowPrivate, "allow-private-addresses", false, "development: accept private and loopback node addresses taken from storage records")
}

func (f objectFlags) asksMailboxes() bool { return f.mailboxes != "" || f.chainSpec != "" }

func checkDirectoryFlags(command string, f objectFlags) error {
	if command == "nodes" && !f.asksMailboxes() {
		return errors.New("missing required flag: --mailboxes (or --chain-spec)")
	}
	if f.asksMailboxes() && command != "nodes" && command != "repair" {
		return errors.New("--mailboxes and --chain-spec go with `object nodes` and `object repair`")
	}
	if f.mailboxCA != "" && f.mailboxes == "" {
		return errors.New("--mailbox-ca goes with --mailboxes")
	}
	return nil
}

// tenantMailboxes returns the mailboxes named by --mailboxes, or else those the
// chain spec publishes.
func tenantMailboxes(f objectFlags) ([]networkvalidator.Mailbox, error) {
	if f.mailboxes == "" {
		published, err := networkvalidator.NetworkMailboxesFromSpec(f.chainSpec)
		if err != nil {
			return nil, fmt.Errorf("--chain-spec: %w", err)
		}
		if published == nil {
			return nil, errors.New("--chain-spec: it publishes no mailbox list; name some with --mailboxes")
		}
		return published.Mailboxes, nil
	}
	var files []string
	if f.mailboxCA != "" {
		files = strings.Split(f.mailboxCA, ",")
	}
	items := strings.Split(f.mailboxes, ",")
	if len(files) > 1 && len(files) != len(items) {
		return nil, fmt.Errorf("--mailbox-ca names %d files for %d mailboxes", len(files), len(items))
	}
	var mailboxes []networkvalidator.Mailbox
	for index, item := range items {
		item = strings.TrimSpace(item)
		if strings.HasPrefix(item, "http://") && !f.allowHTTP {
			return nil, errors.New("--mailboxes: a mailbox is https://; --allow-http-mailboxes is for development")
		}
		mailbox, err := networkvalidator.ParseMailbox(item, f.allowHTTP)
		if err != nil {
			return nil, fmt.Errorf("--mailboxes entry %d: %w", index+1, err)
		}
		if mailbox.TLS() {
			if len(files) == 0 {
				return nil, errors.New("--mailbox-ca is required with https:// mailboxes")
			}
			bundle, err := os.ReadFile(strings.TrimSpace(files[min(index, len(files)-1)]))
			if err == nil {
				err = mailbox.TrustCAs(bundle)
			}
			if err != nil {
				return nil, fmt.Errorf("--mailbox-ca: %w", err)
			}
		}
		mailboxes = append(mailboxes, mailbox)
	}
	return mailboxes, nil
}

// directoryFor reads records of the chain rpc serves, from the tenant's
// mailboxes, checked against that chain's finalized providers.
func directoryFor(ctx context.Context, rpc *blockchainbridge.RPCClient, f objectFlags,
	pin genesisOptions) (*storagedirectory.Directory, error) {
	mailboxes, err := tenantMailboxes(f)
	if err != nil {
		return nil, err
	}
	text, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		return nil, fmt.Errorf("read the chain's genesis: %w", err)
	}
	genesis, err := parseGenesisHex(text)
	if err != nil {
		return nil, fmt.Errorf("read the chain's genesis: %w", err)
	}
	named, err := pin.explicitGenesis()
	if err != nil {
		return nil, err
	}
	if named != nil && *named != *genesis {
		return nil, fmt.Errorf("the node reports genesis %s, not the one you named", hex.EncodeToString(genesis[:]))
	}
	directory := &storagedirectory.Directory{
		Genesis: *genesis,
		Providers: func(ctx context.Context) (map[[32]byte]blockchainbridge.LiveProvider, error) {
			live, _, err := rpc.FinalizedLiveProviders(ctx)
			return live, err
		},
	}
	for _, mailbox := range mailboxes {
		directory.Mailboxes = append(directory.Mailboxes, mailbox)
	}
	return directory, nil
}

// askedNode is one address and the records that name it.
type askedNode struct {
	target  string
	records []storagerecord.Record
	answer  tenantobjects.Invitation
}

// inParallel calls do for 0..n-1, at most askedAtOnce at a time.
func inParallel(n int, do func(int)) {
	slots := make(chan struct{}, askedAtOnce)
	var wait sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		wait.Add(1)
		go func() {
			defer wait.Done()
			defer func() { <-slots }()
			do(i)
		}()
	}
	wait.Wait()
}

// findNodes prints, as --nodes takes them, the nodes that take the tenant's key.
func findNodes(ctx context.Context, store *tenantobjects.Store, directory *storagedirectory.Directory,
	allowPrivate bool, stdout, stderr io.Writer) error {
	listing, err := directory.List(ctx)
	if err != nil {
		return err
	}
	targets := make([]string, len(listing.Records))
	refused := make([]error, len(listing.Records))
	inParallel(len(listing.Records), func(i int) {
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		targets[i], refused[i] = storagedirectory.Resolve(ctx, listing.Records[i].Address, allowPrivate)
	})
	// An address is contacted once, however many accounts name it.
	var nodes []*askedNode
	byTarget := map[string]*askedNode{}
	left := 0
	for i, record := range listing.Records {
		if refused[i] != nil {
			fmt.Fprintf(stderr, "tenantctl: not contacted: %x@%s: %v\n", record.Account, record.Address, refused[i])
			continue
		}
		node := byTarget[targets[i]]
		if node == nil {
			if len(nodes) == maxAskedNodes {
				left++
				continue
			}
			node = &askedNode{target: targets[i]}
			byTarget[targets[i]] = node
			nodes = append(nodes, node)
		}
		node.records = append(node.records, record)
	}
	inParallel(len(nodes), func(i int) {
		ctx, cancel := context.WithTimeout(ctx, askTimeout)
		defer cancel()
		accounts := make([][32]byte, len(nodes[i].records))
		for j, record := range nodes[i].records {
			accounts[j] = record.Account
		}
		nodes[i].answer = store.Ask(ctx, nodes[i].target, accounts)
	})
	if err := ctx.Err(); err != nil {
		return err
	}

	taking := 0
	for _, node := range nodes {
		record := node.records[0]
		for _, named := range node.records {
			if named.Account == node.answer.Account {
				record = named
			}
		}
		address := tenantobjects.NodeAddress{Account: record.Account, HostPort: record.Address}
		if node.answer.Err != nil {
			fmt.Fprintf(stderr, "tenantctl: not usable: %s: %v\n", address, node.answer.Err)
			continue
		}
		taking++
		fmt.Fprintln(stdout, address)
	}
	fmt.Fprintf(stderr, "%d of %d node(s) contacted take your storage key\n", taking, len(nodes))
	if left > 0 {
		fmt.Fprintf(stderr, "tenantctl: warning: stopped at %d addresses; %d more provider(s) were not contacted\n", maxAskedNodes, left)
	}
	for _, problem := range listing.Problems {
		fmt.Fprintf(stderr, "tenantctl: warning: this may not be every node: %s\n", problem)
	}
	return nil
}
