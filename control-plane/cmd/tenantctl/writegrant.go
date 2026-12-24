package main

// The tenant's write grant, from the command line (ADR-068 Amendment 2). `write-grant` signs the
// terms with the tenant's storage key and writes the grant to a file. `put-granted` opens that file,
// checks the grant's terms, and writes one object to one storage node under it (the client checks
// first; the node checks again, and refuses what the grant does not cover). The grant is public; the
// key is not written anywhere.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// runWriteGrant dispatches `tenantctl write-grant` and `tenantctl put-granted`.
func runWriteGrant(command string, args []string, stdout, stderr io.Writer) error {
	switch command {
	case "write-grant":
		return runWriteGrantIssue(args, stdout, stderr)
	case "put-granted":
		return runPutGranted(args, stdout, stderr)
	}
	return fmt.Errorf("unknown command %q", command)
}

// grantedWriteKey loads the tenant's storage key and its composite grant key (the ML-DSA seed beside
// the wallet, made on first use), after the genesis it signs for is pinned.
func grantedWriteKey(keyPath string, genesis [32]byte) (ed25519.PrivateKey, *tenantobjects.GrantKey, error) {
	if err := checkStoredGenesis(keyPath, genesis, false); err != nil {
		return nil, nil, err
	}
	seed, err := loadWalletSeed(keyPath)
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	mldsaSeed, err := compositesig.LoadOrCreateSeedFile(grantSeedPath(keyPath))
	if err != nil {
		return nil, nil, err
	}
	grantKey, err := tenantobjects.NewGrantKey(key, mldsaSeed)
	zeroBytes(mldsaSeed)
	if err != nil {
		return nil, nil, err
	}
	return key, grantKey, nil
}

// parseWriteHex32 reads a 32-byte value written as 64 hex digits, with an optional 0x.
func parseWriteHex32(name, value string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("%s: want 64 hex digits", name)
	}
	copy(out[:], raw)
	return out, nil
}

// parseStreams reads "stdout,stderr,metrics" into the grant's mask.
func parseStreams(value string) (uint8, error) {
	var mask uint8
	for _, name := range strings.Split(value, ",") {
		switch strings.TrimSpace(name) {
		case "stdout":
			mask |= tenantobjects.WriteStreamStdout
		case "stderr":
			mask |= tenantobjects.WriteStreamStderr
		case "metrics":
			mask |= tenantobjects.WriteStreamMetrics
		default:
			return 0, fmt.Errorf("--streams: %q is not stdout, stderr or metrics", name)
		}
	}
	if mask == 0 {
		return 0, errors.New("--streams: name at least one stream")
	}
	return mask, nil
}

// grantFile is the grant as written to disk: public, hex-encoded.
type grantFile struct {
	Body      string `json:"body"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

func runWriteGrantIssue(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("write-grant", flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyPath := flags.String("key", "", "the wallet seed file of the tenant's storage key")
	genesisValue := flags.String("genesis", "", "the chain's genesis hash, 64 hex digits")
	leaseValue := flags.String("lease", "", "the lease the writes are for")
	agentValue := flags.String("agent", "", "the Agent account whose writes the grant covers, 64 hex digits")
	streamsValue := flags.String("streams", "stdout,stderr", "stdout, stderr and/or metrics, comma-separated")
	dayValue := flags.Uint64("max-day-bytes", 0, "the most disk the grant may take in one day window")
	totalValue := flags.Uint64("max-total-bytes", 0, "the most disk the grant may take in all")
	expiryValue := flags.Uint64("expiry", 0, "the finalized block after which the grant is void")
	nodesValue := flags.String("nodes", "", "the storage nodes' accounts, comma-separated, 64 hex digits each (at most 3)")
	outPath := flags.String("out", "", "the file to write the grant to")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *outPath == "" {
		return errors.New("write-grant needs --key and --out")
	}
	genesis, err := parseWriteHex32("--genesis", *genesisValue)
	if err != nil {
		return err
	}
	lease, err := strconv.ParseUint(*leaseValue, 10, 64)
	if err != nil {
		return fmt.Errorf("--lease: %q is not a lease id", *leaseValue)
	}
	agent, err := parseWriteHex32("--agent", *agentValue)
	if err != nil {
		return err
	}
	streams, err := parseStreams(*streamsValue)
	if err != nil {
		return err
	}
	var nodes [][32]byte
	for _, value := range splitLocators(*nodesValue) {
		node, err := parseWriteHex32("--nodes", value)
		if err != nil {
			return err
		}
		nodes = append(nodes, node)
	}
	_, grantKey, err := grantedWriteKey(*keyPath, genesis)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()
	terms := tenantobjects.WriteTerms{
		Genesis: genesis, Lease: lease, Agent: agent, Streams: streams,
		MaxDayBytes: *dayValue, MaxTotalBytes: *totalValue, ExpiryHeight: *expiryValue, Nodes: nodes,
	}
	grant, err := tenantobjects.SignWriteGrant(grantKey, terms)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(grantFile{
		Body:      hex.EncodeToString(grant.Body),
		PublicKey: hex.EncodeToString(grant.PublicKey),
		Signature: hex.EncodeToString(grant.Signature),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, append(out, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "write grant for lease %d written to %s (expires at finalized height %d)\n", lease, *outPath, *expiryValue)
	return nil
}

// readGrantFile reads a grant written by write-grant.
func readGrantFile(path string) (tenantobjects.WriteGrant, error) {
	var g tenantobjects.WriteGrant
	raw, err := os.ReadFile(path)
	if err != nil {
		return g, err
	}
	var file grantFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return g, fmt.Errorf("%s: not a grant file: %w", path, err)
	}
	if g.Body, err = hex.DecodeString(file.Body); err != nil {
		return g, fmt.Errorf("%s: body: %w", path, err)
	}
	if g.PublicKey, err = hex.DecodeString(file.PublicKey); err != nil {
		return g, fmt.Errorf("%s: public key: %w", path, err)
	}
	if g.Signature, err = hex.DecodeString(file.Signature); err != nil {
		return g, fmt.Errorf("%s: signature: %w", path, err)
	}
	return g, nil
}

func runPutGranted(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("put-granted", flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyPath := flags.String("key", "", "the wallet seed file of the tenant's storage key")
	grantPath := flags.String("grant", "", "the grant file from write-grant")
	nameValue := flags.String("name", "", "the object name: observation/<lease>/<stream>/<segment>/<leaf>")
	filePath := flags.String("file", "", "the bytes to write")
	nodeValue := flags.String("node", "", "the storage node, <account>@<host>:<port>")
	chainValue := flags.String("chain", "", "the chain's JSON-RPC endpoint (the node keys are read from it)")
	trustRPC := flags.Bool("trust-rpc", false, "accept an RPC endpoint that is not HTTPS (see checkChainTrust)")
	heightValue := flags.Uint64("finalized-height", 0, "the finalized height now, for the grant's expiry")
	dayValue := flags.Uint64("day-bytes", 0, "the disk the tenant has already written under the grant in this day window")
	totalValue := flags.Uint64("total-bytes", 0, "the disk the tenant has already written under the grant in all")
	genesisValue := flags.String("genesis", "", "the chain's genesis hash, 64 hex digits (pins the key, as write-grant does)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *grantPath == "" || *nameValue == "" || *filePath == "" || *nodeValue == "" || *chainValue == "" {
		return errors.New("put-granted needs --key, --grant, --name, --file, --node and --chain")
	}
	genesis, err := parseWriteHex32("--genesis", *genesisValue)
	if err != nil {
		return err
	}
	grant, err := readGrantFile(*grantPath)
	if err != nil {
		return err
	}
	key, grantKey, err := grantedWriteKey(*keyPath, genesis)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()
	// The grant carries the tenant's composite public key (ADR-050), so it opens under that key.
	terms, err := tenantobjects.OpenWriteGrant(grant, grantKey.PublicKey())
	if err != nil {
		return fmt.Errorf("the grant does not open for this key: %w", err)
	}
	if terms.Genesis != genesis {
		return errors.New("the grant is for another chain")
	}
	blob, err := os.ReadFile(*filePath)
	if err != nil {
		return err
	}
	node, err := tenantobjects.ParseNodeAddress(*nodeValue)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	endpoints, err := tenantclient.ParseEndpoints(*chainValue)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: put-granted takes one endpoint")
	}
	if err := checkChainTrust(endpoints, *trustRPC, stderr); err != nil {
		return err
	}
	bridge, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	store, err := tenantobjects.Open(tenantobjects.Config{Key: key, Keys: tenantobjects.Registry{RPC: bridge}})
	if err != nil {
		return err
	}
	accepted, err := store.PutGranted(ctx, node, grant, terms, *nameValue, blob, *heightValue, *dayValue, *totalValue)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: %s accepted at finalized height %d\n", node, *nameValue, accepted)
	return nil
}
