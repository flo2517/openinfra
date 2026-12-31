package main

// `tenantctl object` stores encrypted objects on storage nodes run by
// providers (ADR-068). No Control Plane is in the path.
//
//	tenantctl keystore new --out storage.key        the storage client key, independent of the wallet
//	tenantctl object key --key storage.key          its public half, for the node operators to list
//	tenantctl object put    --name N --file F --nodes <account>@<host>:<port>,... [--replace]
//	tenantctl object get    --name N --out F
//	tenantctl object ls
//	tenantctl object rm     --name N
//	tenantctl object audit  --name N
//	tenantctl object repair --name N --nodes ...
//	tenantctl object repair --all --nodes ... [--every 1h [--grace 24h]] [--bucket N --wallet F]
//	tenantctl object repair --reencrypt (--name N | --all) --nodes ...
//	                                                check every object and restore lost copies, once or until stopped
//	tenantctl object prune                          ask again for unconfirmed deletions
//	tenantctl object seal                           list an index written by an earlier version and, once confirmed, authenticate it
//	tenantctl object grant-key --key storage.key    make the ML-DSA half of the grant key and print the id the node operators list
//	tenantctl object grant-key --key new.key --account <hex>
//	                                                after a change of key: print the id the operators list for that account,
//	                                                from the new key and the ML-DSA half of the replaced one (ADR-068 Amendment 5)
//	tenantctl object grant  --lease N --name N [--name N]... [--ttl 1h] --out F
//	                                                let the Agent of that lease, and no other, read those objects until then,
//	                                                the lease's end at the latest (ADR-068 Amendment 1)
//
// All but `key` and `grant-key` take --index; all that reach a node take --key
// and --chain (`grant` reads the genesis and the lease from it); put, get and grant
// take --root (`tenantctl secrets init`).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/storagedirectory"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const objectUsage = `usage: tenantctl object key    --key <file>
   or: tenantctl object put    --index <file> --root <file> --key <file> --chain <json-rpc> --nodes <account>@<host>:<port>,... --name <name> --file <file> [--replace]
   or: tenantctl object get    --index <file> --root <file> --key <file> --chain <json-rpc> --name <name> --out <file>
   or: tenantctl object ls     --index <file> [--root <file>]
   or: tenantctl object rm     --index <file> --root <file> --key <file> --chain <json-rpc> --name <name>
   or: tenantctl object audit  --index <file> --key <file> --chain <json-rpc> --name <name> [--root <file>]
   or: tenantctl object repair --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ... --name <name>
   or: tenantctl object repair --all --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ... [--every <duration> [--grace <duration>]] [--bucket <name> --wallet <file>]
   or: tenantctl object repair --reencrypt (--name <name> | --all) --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ...
   or: tenantctl object nodes  --key <file> --chain <json-rpc> (--mailboxes <url[,url]> [--mailbox-ca <file[,file]>] | --chain-spec <file>)
   or: tenantctl object prune  --index <file> --root <file> --key <file> --chain <json-rpc>
   or: tenantctl object seal   --index <file> --root <file>
   or: tenantctl object grant-key --key <file> [--account <hex>]
   or: tenantctl object grant  --index <file> --root <file> --key <file> --chain <json-rpc> --lease <id> --account <hex> --name <name> [--name <name>]... --out <file> [--ttl <duration>] [--reader <agent key>] [--genesis <hex>]
   or: tenantctl object keygen --root <file> --out <file>
   or: tenantctl object publish   --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ... --bucket <name> --wallet <file> [--genesis <hex>]
   or: tenantctl object pull      --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ... --bucket <name> (--account <hex> | --wallet <file>) [--discard]
   or: tenantctl object buckets   --root <file> --key <file> --chain <json-rpc> --nodes ... (--account <hex> | --wallet <file>)
   or: tenantctl object unpublish --index <file> --root <file> --key <file> --chain <json-rpc> --wallet <file> [--genesis <hex>]
   or: tenantctl object commit    --index <file> --root <file> --key <file> --chain <json-rpc> --nodes ... --wallet <file> --max-deposit <units> [--replace]
   or: tenantctl object uncommit  --key <file> --chain <json-rpc> --nodes ... --wallet <file>
   or: tenantctl object claim     --chain <json-rpc> --wallet <file> [--nodes ...]
   or: tenantctl object status    --index <file> [--root <file>]
   or: tenantctl object names   --key <file> --chain <json-rpc> --nodes ... --prefix observation/<lease>/ [--start-after <name>]
   or: tenantctl object rm-name --key <file> --chain <json-rpc> --nodes ... --name <name> [--name <name>]...`

type objectFlags struct {
	index, root, key, chain, nodes, name, file, out string
	prefix, startAfter                              string
	bucket, wallet, account                         string
	replace, trustRPC, discard                      bool
	reader, lease                                   string
	names                                           nameList
	ttl                                             time.Duration
	ttlSet                                          bool
	all                                             bool
	reencrypt                                       bool
	every, grace                                    time.Duration

	mailboxes, mailboxCA, chainSpec string
	allowHTTP, allowPrivate         bool
	maxDeposit                      string
}

// nameList is --name, which `grant` takes once per object. The other commands
// use the last one given.
type nameList []string

func (n *nameList) String() string { return strings.Join(*n, ",") }

func (n *nameList) Set(value string) error {
	*n = append(*n, value)
	return nil
}

// objectRequired names the flags each command cannot run without.
var objectRequired = map[string][]string{
	"key":   {"key"},
	"put":   {"index", "root", "key", "chain", "nodes", "name", "file"},
	"get":   {"index", "root", "key", "chain", "name", "out"},
	"ls":    {"index"},
	"rm":    {"index", "root", "key", "chain", "name"},
	"prune": {"index", "root", "key", "chain"},
	"seal":  {"index", "root"},
	"audit": {"index", "key", "chain", "name"},
	// --name, or --all (checked below).
	"repair": {"index", "root", "key", "chain", "nodes"},
	"nodes":  {"key", "chain"},

	"grant-key": {"key"},
	"grant":     {"index", "root", "key", "chain", "lease", "account", "name", "out"},
	// ADR-080.
	"commit":   {"index", "root", "key", "chain", "nodes", "wallet", "max-deposit"},
	"uncommit": {"key", "chain", "nodes", "wallet"},
	"claim":    {"chain", "wallet"},
	// ADR-074.
	"keygen":    {"root", "out"},
	"publish":   {"index", "root", "key", "chain", "nodes", "bucket", "wallet"},
	"pull":      {"index", "root", "key", "chain", "nodes", "bucket"},
	"buckets":   {"root", "key", "chain", "nodes"},
	"unpublish": {"index", "root", "key", "chain", "wallet"},
	"status":    {"index"},
	// ADR-068 Amendment 2.
	"names":   {"key", "chain", "nodes", "prefix"},
	"rm-name": {"key", "chain", "nodes", "name"},
}

func runObject(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, objectUsage)
		return errors.New("an `object` command is required")
	}
	command := args[0]
	required, known := objectRequired[command]
	if !known {
		fmt.Fprintln(stderr, objectUsage)
		return fmt.Errorf("unknown `object` command %q", command)
	}

	var f objectFlags
	flags := flag.NewFlagSet("tenantctl object "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&f.index, "index", "", "the local object index; losing it loses the objects")
	flags.StringVar(&f.root, "root", "", "the tenant secrets root seed file (`tenantctl secrets init`)")
	flags.StringVar(&f.key, "key", "", "the storage client key: a keystore or seed file of its own, not the wallet (`tenantctl keystore new`)")
	flags.StringVar(&f.chain, "chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	flags.BoolVar(&f.trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	flags.StringVar(&f.nodes, "nodes", "", "storage nodes, comma-separated <account>@<host>:<port>")
	flags.Var(&f.names, "name", "the object's name (`grant`: once per object)")
	flags.StringVar(&f.file, "file", "", "the file to store")
	flags.StringVar(&f.out, "out", "", "where to write the object, or the grant")
	flags.StringVar(&f.reader, "reader", "", "`grant`: the key the lease's Agent must have, 64 hex digits; by default the one its provider registered")
	flags.StringVar(&f.lease, "lease", "", "`grant`: the lease the reader serves")
	flags.StringVar(&f.account, "account", "", "an account, 64 hex digits (`tenantctl account` prints yours): for `grant` the one the lease must belong to; for `pull` and `buckets` the publishing one, when the wallet is not at hand; for `grant-key` the one the node operators list, when --key has replaced it")
	flags.DurationVar(&f.ttl, "ttl", defaultGrantTTL, "`grant`: how long the grant lasts, up to the lease's end; by default the shorter of 24h and what is left of the lease")
	flags.BoolVar(&f.replace, "replace", false, "`put`: replace an object of the same name; `commit`: replace a node's commitment to another list")
	flags.StringVar(&f.bucket, "bucket", "", "the published bucket's name; it never goes on chain")
	flags.StringVar(&f.wallet, "wallet", "", "the wallet that signs the bucket's pointer (and pays for it)")
	flags.BoolVar(&f.discard, "discard", false, "let `pull` drop changes that were not published")
	flags.StringVar(&f.prefix, "prefix", "", "`names`: observation/<lease>/, optionally with more of the name")
	flags.StringVar(&f.startAfter, "start-after", "", "`names`: only names after this one")
	flags.BoolVar(&f.all, "all", false, "`repair`: every object of the index")
	flags.BoolVar(&f.reencrypt, "reencrypt", false, "`repair`: give each holder of an older object a ciphertext of its own")
	flags.DurationVar(&f.every, "every", 0, "`repair --all`: run again after this long, until stopped")
	flags.DurationVar(&f.grace, "grace", defaultRepairGrace, "`repair --all --every`: how long an object that still has two copies may stay short before it is copied again")
	flags.StringVar(&f.maxDeposit, "max-deposit", "", "`commit`: the most units one node's commitment may hold from the wallet")
	f.directoryFlags(flags)
	genesis := genesisFlags(flags)
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	flags.Visit(func(set *flag.Flag) { f.ttlSet = f.ttlSet || set.Name == "ttl" })
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if len(f.names) > 0 {
		f.name = f.names[len(f.names)-1]
	}
	for _, name := range required {
		if flags.Lookup(name).Value.String() != "" {
			continue
		}
		// These three did without the root before the whole index was
		// authenticated.
		if name == "root" && (command == "rm" || command == "prune" || command == "repair") {
			return fmt.Errorf("missing required flag: --root: `object %s` writes the index, which is authenticated "+
				"with your secrets root (the file `tenantctl secrets init` made; see \"Upgrading\" in "+
				"deployments/object-storage.md)", command)
		}
		return fmt.Errorf("missing required flag: --%s", name)
	}

	if command == "repair" {
		if err := checkRepairFlags(flags, f); err != nil {
			return err
		}
	}
	if err := checkDirectoryFlags(command, f); err != nil {
		return err
	}

	if command == "keygen" {
		return writeStorageKey(f.root, f.out, stdout)
	}

	var key ed25519.PrivateKey
	if f.key != "" {
		seed, err := loadWalletSeed(f.key)
		if err != nil {
			return err
		}
		key = ed25519.NewKeyFromSeed(seed)
		zeroBytes(seed)
	}
	if command == "key" {
		public, _ := key.Public().(ed25519.PublicKey)
		fmt.Fprintln(stdout, hex.EncodeToString(public))
		return nil
	}

	if command == "grant-key" {
		return printGrantKeyID(key, f, stdout, stderr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	config := tenantobjects.Config{IndexPath: f.index}
	var rpc *blockchainbridge.RPCClient
	var chain tenantobjects.Chain
	if command != "ls" && command != "seal" && command != "status" {
		endpoints, err := tenantclient.ParseEndpoints(f.chain)
		if err != nil {
			return fmt.Errorf("--chain: %w", err)
		}
		if len(endpoints) != 1 {
			return errors.New("--chain: `object` takes one endpoint")
		}
		if err := checkChainTrust(endpoints, f.trustRPC, stderr); err != nil {
			return err
		}
		rpc, err = blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
		if err != nil {
			return err
		}
		config.Key, config.Keys = key, tenantobjects.Registry{RPC: rpc}
		config.AllowPrivateAddresses = f.allowPrivate
		if command == "publish" || command == "pull" || command == "buckets" || command == "unpublish" ||
			command == "commit" || command == "uncommit" || command == "claim" ||
			command == "repair" && f.bucket != "" {
			if chain, err = bucketChainFor(ctx, endpoints[0], f, *genesis, stderr); err != nil {
				return err
			}
		}
	}
	if f.root != "" {
		root, err := loadTenantRoot(f.root)
		if err != nil {
			return err
		}
		config.Root = root
	}
	var nodes []tenantobjects.NodeAddress
	for _, value := range splitLocators(f.nodes) {
		address, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		nodes = append(nodes, address)
	}
	// A claim names accounts and reads nothing of the objects.
	if command == "claim" {
		return claimObjects(ctx, chain, nodes, stdout)
	}
	var directory *storagedirectory.Directory
	if f.asksMailboxes() {
		var err error
		if directory, err = directoryFor(ctx, rpc, f, *genesis); err != nil {
			return err
		}
		config.Locator = directory
	}
	store, err := tenantobjects.Open(config)
	if err != nil {
		return err
	}
	// Only the root can check the index. Without it these still work, and say
	// so: the output is whatever the file holds.
	if config.Root == nil && (command == "ls" || command == "audit" || command == "status") {
		fmt.Fprintln(stderr, "tenantctl: not verified: without --root, nothing checks that your secrets root wrote this index")
	}

	warn := func(failed []tenantobjects.NodeFailure, what string) {
		for _, failure := range failed {
			fmt.Fprintf(stderr, "tenantctl: warning: %s: %v\n", what, failure)
		}
	}
	switch command {
	case "names":
		return listNames(ctx, store, nodes, f.prefix, f.startAfter, stdout, stderr)
	case "rm-name":
		return removeNames(ctx, store, nodes, f.names, stdout)
	case "grant":
		return writeGrant(ctx, store, rpc, key, f, *genesis, stdout)
	case "status":
		status, err := store.Status()
		if err != nil {
			return err
		}
		switch {
		case !status.Published:
			fmt.Fprintln(stdout, "not published")
		case status.Unpublished:
			fmt.Fprintf(stdout, "bucket %q, sequence %d, with unpublished changes\n", status.Name, status.Sequence)
		default:
			fmt.Fprintf(stdout, "bucket %q, sequence %d, published\n", status.Name, status.Sequence)
		}
	case "publish":
		status, err := store.Status()
		if err != nil {
			return err
		}
		if !status.Published {
			fmt.Fprint(stderr, publishNotice)
		}
		result, err := store.Publish(ctx, chain, f.bucket, nodes)
		warn(result.Failures, "node not used")
		if err != nil {
			return err
		}
		warn(result.Stale, "not deleted yet (`prune` asks again)")
		fmt.Fprintf(stdout, "published %q: sequence %d, %d objects, manifest on %d/%d nodes\n",
			f.bucket, result.Sequence, result.Objects, len(result.Holders), tenantobjects.Replicas)
	case "pull":
		result, err := store.Pull(ctx, chain, chain.Account(), f.bucket, nodes, f.discard)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "pulled %q: sequence %d, %d objects\n", f.bucket, result.Sequence, result.Objects)
	case "buckets":
		buckets, err := store.Buckets(ctx, chain, chain.Account(), nodes)
		if err != nil {
			return err
		}
		for _, bucket := range buckets {
			if bucket.Err != nil {
				fmt.Fprintf(stderr, "tenantctl: warning: bucket %x: %v\n", bucket.ID, bucket.Err)
				continue
			}
			fmt.Fprintf(stdout, "%d\t%d objects\t%q\n", bucket.Sequence, bucket.Objects, bucket.Name)
		}
	case "unpublish":
		failed, err := store.Unpublish(ctx, chain)
		if err != nil {
			return err
		}
		warn(failed, "not deleted yet (`prune` asks again)")
		fmt.Fprintln(stdout, "unpublished: the record is gone from the chain and its deposit released")
	case "put":
		source, err := os.Open(f.file)
		if err != nil {
			return err
		}
		defer func() { _ = source.Close() }()
		_, statErr := os.Stat(f.index)
		result, err := store.Put(ctx, f.name, source, nodes, f.replace)
		if err != nil {
			return err
		}
		if errors.Is(statErr, fs.ErrNotExist) {
			fmt.Fprintf(stderr, "Created the object index %s. Back it up: it holds the only copy of each object's wrapped key,\nand losing it loses the objects even if you still have the secrets root.\n", f.index)
		}
		warn(result.Failures, "node not used")
		warn(result.Stale, "the replaced copy was not deleted")
		remindToPublish(store, stderr)
		fmt.Fprintf(stdout, "stored %q: %d/%d copies\n", f.name, len(result.Holders), tenantobjects.Replicas)
		for _, holder := range result.Holders {
			fmt.Fprintln(stdout, "  "+holder)
		}
	case "get":
		failed, err := store.Get(ctx, f.name, f.out)
		if err != nil {
			return err
		}
		warn(failed, "holder skipped")
		fmt.Fprintf(stdout, "wrote %q to %s\n", f.name, f.out)
	case "ls":
		objects, err := store.List()
		if err != nil {
			return err
		}
		for _, object := range objects {
			fmt.Fprintf(stdout, "%d\t%d holders\t%q\n", object.Size, len(object.Holders), object.Name)
		}
	case "seal":
		sealed, err := store.Seal(confirmSeal(stdout))
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "authenticated %d index entries\n", sealed)
	case "rm":
		failed, err := store.Remove(ctx, f.name)
		if err != nil {
			return err
		}
		warn(failed, "did not confirm the deletion (its ciphertext can no longer be opened)")
		fmt.Fprintf(stdout, "removed %q and its key from this index (an older copy of the index can still open a copy a node keeps)\n", f.name)
		remindToPublish(store, stderr)
	case "prune":
		result, err := store.Prune(ctx)
		if err != nil {
			return err
		}
		warn(result.Failures, "still holds a leftover blob")
		fmt.Fprintf(stdout, "cleared %d leftover blob(s)\n", result.Cleared)
	case "audit":
		results, err := store.Audit(ctx, f.name)
		if err != nil {
			return err
		}
		failed := 0
		for _, result := range results {
			if result.Err != nil {
				failed++
				fmt.Fprintf(stdout, "FAIL\t%s\t%v\n", result.Node, result.Err)
				continue
			}
			fmt.Fprintf(stdout, "ok\t%s\n", result.Node)
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d holders failed the audit; `tenantctl object repair` restores the copies", failed, len(results))
		}
	case "commit":
		return commitObjects(ctx, store, chain, nodes, f, stdout)
	case "uncommit":
		return uncommitObjects(ctx, chain, nodes, stdout)
	case "nodes":
		return findNodes(ctx, store, directory, f.allowPrivate, stdout, stderr)
	case "repair":
		if f.reencrypt {
			return reencrypt(ctx, store, nodes, f, stdout, stderr)
		}
		if f.all {
			return repairAll(ctx, store, chain, nodes, f, stdout, stderr)
		}
		result, err := store.Repair(ctx, f.name, nodes)
		for _, move := range result.Moved {
			fmt.Fprintf(stdout, "moved\t%q\t%s -> %s\n", f.name, move.From, move.To)
		}
		warn(result.Failures, "node")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%q: %d good copies\n", f.name, len(result.Good))
	}
	return nil
}

// sealAnswer is read for the confirmation of `object seal`.
var sealAnswer io.Reader = os.Stdin

// confirmSeal shows what an unauthenticated index names and asks for a "yes":
// authenticating it vouches for all of it, deletions `prune` would ask for
// included.
func confirmSeal(stdout io.Writer) func(tenantobjects.SealReport) bool {
	return func(report tenantobjects.SealReport) bool {
		fmt.Fprintf(stdout, "This index is not authenticated. It names %d object(s):\n", len(report.Objects))
		for _, object := range report.Objects {
			fmt.Fprintf(stdout, "  %q  %d bytes\n", object.Name, object.Size)
			if object.BlobID != nil {
				fmt.Fprintf(stdout, "      blob %x\n", object.BlobID)
			}
			for _, blob := range object.Copies {
				fmt.Fprintf(stdout, "      blob %x\n", blob)
			}
			for _, holder := range object.Holders {
				fmt.Fprintf(stdout, "      on %q\n", holder)
			}
		}
		if len(report.Leftovers) > 0 {
			fmt.Fprintf(stdout, "and %d leftover blob(s) that `prune` would delete:\n", len(report.Leftovers))
			for _, leftover := range report.Leftovers {
				fmt.Fprintf(stdout, "  blob %x\n", leftover.BlobID)
				for _, node := range leftover.Nodes {
					fmt.Fprintf(stdout, "      on %q\n", node)
				}
			}
		}
		fmt.Fprint(stdout, "Authenticate it only if all of this is yours. Type yes: ")
		answer, err := bufio.NewReader(sealAnswer).ReadString('\n')
		return (err == nil || errors.Is(err, io.EOF)) && strings.TrimSpace(answer) == "yes"
	}
}

// grantSeedPath is where the ML-DSA half of the grant key is kept, beside the
// storage key.
func grantSeedPath(keyPath string) string { return keyPath + ".mldsa" }

// printGrantKeyID prints the id a node operator lists as a tenant's grant_key_id. It is over the listed public key
// and the ML-DSA half. With --account, --key is a key that replaced that account: a storage node follows the change by
// itself, and keeps to the id it lists, so the ML-DSA half stays the replaced key's (ADR-068 Amendment 5).
func printGrantKeyID(key ed25519.PrivateKey, f objectFlags, stdout, stderr io.Writer) error {
	var account []byte
	if f.account != "" {
		decoded, err := hex.DecodeString(strings.TrimPrefix(f.account, "0x"))
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return errors.New("--account must be an account, 64 hex digits")
		}
		account = decoded
	}
	load := compositesig.LoadOrCreateSeedFile
	if account != nil {
		// A new ML-DSA half would have an id that no operator has listed.
		load = compositesig.ReadSeedFile
	}
	mldsaSeed, err := load(grantSeedPath(f.key))
	if account != nil && errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s does not exist: copy the .mldsa file of the key you replaced to that name", grantSeedPath(f.key))
	}
	if err != nil {
		return err
	}
	grantKey, err := tenantobjects.NewGrantKey(key, mldsaSeed)
	zeroBytes(mldsaSeed)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()
	if account == nil {
		fmt.Fprintln(stdout, grantKey.ID())
		return nil
	}
	listed := grantKey.PublicKey()
	copy(listed, account)
	id := compositesig.ShortID(listed)
	fmt.Fprintln(stdout, hex.EncodeToString(id[:]))
	fmt.Fprintf(stderr, "the node operators list public_key %x with this grant_key_id\n", account)
	return nil
}

// defaultGrantTTL is how long a grant lasts when the lease has longer to run.
const defaultGrantTTL = 24 * time.Hour

// writeGrant signs a read grant for the named objects and writes it to --out.
// The lease read from the chain names the reader and bounds the expiry. Only
// the grant is written: what the reader needs to open the objects belongs in a
// sealed spec, which this command does not make.
func writeGrant(ctx context.Context, store *tenantobjects.Store, rpc *blockchainbridge.RPCClient, storage ed25519.PrivateKey, f objectFlags, pin genesisOptions, stdout io.Writer) error {
	// `grant` signs with no wallet: there is no pin to move.
	if pin.Accept {
		return errors.New("--accept-genesis re-pins a wallet: `object grant` takes none")
	}
	terms := tenantobjects.GrantTerms{}
	var err error
	if terms.Lease, err = strconv.ParseUint(f.lease, 10, 64); err != nil {
		return fmt.Errorf("--lease: %q is not a lease id", f.lease)
	}
	owner, err := hex.DecodeString(strings.TrimPrefix(f.account, "0x"))
	if err != nil || len(owner) != 32 {
		return errors.New("--account must be an account, 64 hex digits")
	}
	var named []byte
	if f.reader != "" {
		if named, err = hex.DecodeString(strings.TrimPrefix(f.reader, "0x")); err != nil || len(named) != len(terms.Reader) {
			return errors.New("--reader must be the reader's Ed25519 key, 64 hex digits")
		}
	}
	if f.ttlSet && (f.ttl <= 0 || f.ttl > tenantobjects.MaxGrantLifetime) {
		return fmt.Errorf("--ttl must be above 0 and %s at most", tenantobjects.MaxGrantLifetime)
	}

	// The ML-DSA half is not made here: a new one would have an id that no node
	// operator has listed.
	mldsaSeed, err := compositesig.ReadSeedFile(grantSeedPath(f.key))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s does not exist: run `tenantctl object grant-key --key %s` and give the id it prints to the node operators", grantSeedPath(f.key), f.key)
	}
	if err != nil {
		return err
	}
	grantKey, err := tenantobjects.NewGrantKey(storage, mldsaSeed)
	zeroBytes(mldsaSeed)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()

	want, err := pin.explicitGenesis()
	if err != nil {
		return err
	}
	hash, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	genesis, err := parseGenesisHex(hash)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	if want != nil && *want != *genesis {
		return fmt.Errorf("the node reports genesis %x, not the %x the command names: no grant made", *genesis, *want)
	}
	terms.Genesis = *genesis

	lease, err := tenantobjects.Registry{RPC: rpc}.Lease(ctx, terms.Lease)
	if err != nil {
		return err
	}
	if !bytes.Equal(owner, lease.Consumer[:]) {
		return fmt.Errorf("lease %d belongs to account %x, not to --account: no grant made", terms.Lease, lease.Consumer)
	}
	if named != nil && !bytes.Equal(named, lease.Reader[:]) {
		return fmt.Errorf("--reader is not the key of the provider of lease %d, which is %x", terms.Lease, lease.Reader)
	}
	terms.Reader = lease.Reader
	ttl := f.ttl
	if !f.ttlSet {
		ttl = min(defaultGrantTTL, lease.Remaining)
	} else if ttl > lease.Remaining {
		return fmt.Errorf("--ttl %s goes past the end of lease %d, which has %s left", ttl, terms.Lease, lease.Remaining)
	}
	if err := refuseSpentGrantTTL(ttl, lease.Remaining); err != nil {
		return err
	}
	terms.NotAfter = time.Now().Add(ttl)

	grant, objects, err := store.Delegate(f.names, grantKey, terms)
	if err != nil {
		return err
	}
	for i := range objects {
		objects[i].Zero()
	}
	encoded, err := proto.Marshal(grant)
	if err != nil {
		return fmt.Errorf("encode the grant: %w", err)
	}
	// Replaced whole, through a temp file that is synced and renamed: an earlier grant
	// at --out survives a failed write, and no truncated grant is left at the path.
	if err := writeFileDurable(f.out, encoded); err != nil {
		return fmt.Errorf("write the grant: %w", err)
	}
	fmt.Fprintf(stdout, "wrote %s: reader %x may read %d object(s) for lease %d (provider %x, consumer %x) until %s\n",
		f.out, terms.Reader, len(objects), terms.Lease, lease.Provider, lease.Consumer, terms.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// refuseSpentGrantTTL refuses a grant that would be over the moment it is made.
// The default TTL is the lease's remaining term, so a lease with no time left
// would otherwise print a success for a grant nobody can use.
func refuseSpentGrantTTL(ttl, remaining time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("the lease has %s left: a grant with a TTL of %s would be over at once; no grant made", remaining, ttl)
	}
	return nil
}
