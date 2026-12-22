package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
	"github.com/openinfra/network/pkg/tenantsnapshot"
)

const snapshotUsage = `usage: tenantctl snapshot keygen --out <file>
   or: tenantctl snapshot create  --snapshot-key <file> --key <file> --root <file> --vault <dir> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --stream <file> --anchor-out <file>
   or: tenantctl snapshot verify  --anchor <file> --root <file> --vault <dir> --key <file> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,...
   or: tenantctl snapshot restore --anchor <file> --root <file> --vault <dir> --key <file> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --dst <empty dir>`

// snapshotAnchor is what a restore needs besides the vault and the nodes. It
// holds identifiers and public values only; the DEK stays wrapped in the vault.
type snapshotAnchor struct {
	SnapshotID   string `json:"snapshot_id"`
	TenantKeyID  string `json:"tenant_key_id"`
	TenantPub    string `json:"tenant_pub"`
	ChainGenesis string `json:"chain_genesis"`
}

func runSnapshot(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, snapshotUsage)
		return errors.New("a `snapshot` command is required")
	}
	command := args[0]
	switch command {
	case "keygen":
		return snapshotKeygen(args[1:], stdout, stderr)
	case "create", "verify", "restore":
		return snapshotRun(command, args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, snapshotUsage)
	return fmt.Errorf("unknown `snapshot` command %q", command)
}

func snapshotKeygen(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl snapshot keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("out", "", "where to write the composite seed (mode 0600)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("missing required flag: --out")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("keygen: %s already exists; refusing to reuse it", *out)
	}
	seed := make([]byte, compositesig.SeedSize)
	defer zeroBytes(seed)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	if err := compositesig.CreateSeedFile(*out, seed); err != nil {
		return err
	}
	key, err := loadCompositeKey(*out)
	if err != nil {
		return err
	}
	defer key.Wipe()
	id := key.ShortID()
	fmt.Fprintln(stdout, hex.EncodeToString(id[:]))
	return nil
}

func loadCompositeKey(path string) (*compositesig.PrivateKey, error) {
	seed, err := compositesig.ReadCompositeSeedFile(path)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(seed)
	return compositesig.NewPrivateKey(compositesig.Composite65, seed)
}

func snapshotRun(command string, args []string, stdout, stderr io.Writer) error {
	var (
		snapshotKey, keyFile, rootFile, vaultDir, chain, index, nodesFlag string
		stream, anchorOut, anchorIn, dst                                  string
		trustRPC                                                          bool
	)
	flags := flag.NewFlagSet("tenantctl snapshot "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&snapshotKey, "snapshot-key", "", "the snapshot signing key (`tenantctl snapshot keygen`)")
	flags.StringVar(&keyFile, "key", "", "the storage client key: a keystore or seed file")
	flags.StringVar(&rootFile, "root", "", "the tenant secrets root seed file")
	flags.StringVar(&vaultDir, "vault", "", "the directory of wrapped snapshot keys")
	flags.StringVar(&chain, "chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	flags.BoolVar(&trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint")
	flags.StringVar(&index, "index", "", "the local object index")
	flags.StringVar(&nodesFlag, "nodes", "", "storage nodes, comma-separated <account>@<host>:<port>")
	flags.StringVar(&stream, "stream", "", "create: the ARCHIVE_V1 stream to snapshot")
	flags.StringVar(&anchorOut, "anchor-out", "", "create: where to write the anchor")
	flags.StringVar(&anchorIn, "anchor", "", "verify, restore: the anchor written by create")
	flags.StringVar(&dst, "dst", "", "restore: an empty staging directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	required := map[string][]string{
		"create":  {"snapshot-key", "key", "root", "vault", "chain", "index", "nodes", "stream", "anchor-out"},
		"verify":  {"anchor", "key", "root", "vault", "chain", "index", "nodes"},
		"restore": {"anchor", "key", "root", "vault", "chain", "index", "nodes", "dst"},
	}[command]
	for _, name := range required {
		if flags.Lookup(name).Value.String() == "" {
			return fmt.Errorf("missing required flag: --%s", name)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	seed, err := loadWalletSeed(keyFile)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: `snapshot` takes one endpoint")
	}
	if err := checkChainTrust(endpoints, trustRPC, stderr); err != nil {
		return err
	}
	root, err := tenantsecrets.LoadRoot(rootFile)
	if err != nil {
		return err
	}
	vault, err := tenantsnapshot.OpenKeyVault(vaultDir, root)
	if err != nil {
		return err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	var nodes []tenantobjects.NodeAddress
	for _, value := range splitLocators(nodesFlag) {
		address, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		nodes = append(nodes, address)
	}
	store, err := tenantobjects.Open(tenantobjects.Config{
		IndexPath: index,
		Root:      root,
		Key:       ed25519.NewKeyFromSeed(seed),
		Keys:      tenantobjects.Registry{RPC: rpc},
	})
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "tenantctl-snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	put, get := tenantsnapshot.StoreAdapter(store, nodes, tmp)

	switch command {
	case "create":
		return snapshotCreate(ctx, stdout, snapshotCreateArgs{
			snapshotKey: snapshotKey, seed: seed, rpc: endpoints[0],
			vault: vault, put: put, stream: stream, anchorOut: anchorOut,
		})
	case "verify":
		anchor, err := readAnchor(anchorIn, vault)
		if err != nil {
			return err
		}
		if err := tenantsnapshot.Verify(ctx, get, anchor); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "verified")
		return nil
	default: // restore
		anchor, err := readAnchor(anchorIn, vault)
		if err != nil {
			return err
		}
		if err := tenantsnapshot.Restore(ctx, get, anchor, dst); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "restored")
		return nil
	}
}

type snapshotCreateArgs struct {
	snapshotKey string
	seed        []byte
	rpc         string
	vault       *tenantsnapshot.KeyVault
	put         tenantsnapshot.ObjectPut
	stream      string
	anchorOut   string
}

func snapshotCreate(ctx context.Context, stdout io.Writer, a snapshotCreateArgs) error {
	stream, err := os.ReadFile(a.stream)
	if err != nil {
		return err
	}
	key, err := loadCompositeKey(a.snapshotKey)
	if err != nil {
		return err
	}
	defer key.Wipe()
	client, err := tenantclient.NewClient(a.rpc, a.seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain genesis: %w", err)
	}
	var params tenantsnapshot.CreateParams
	params.Key = key
	params.ChainGenesis = genesis
	params.Consistency = 1 // CRASH: the archive is a crash-consistent copy
	for _, field := range []*[32]byte{&params.SnapshotID, &params.DEK, &params.CommitSalt} {
		if _, err := rand.Read(field[:]); err != nil {
			return err
		}
	}
	if err := a.vault.Save(params.SnapshotID, params.DEK); err != nil {
		return err
	}
	m, err := tenantsnapshot.Create(ctx, a.put, params, stream)
	if err != nil {
		return err
	}
	anchor := snapshotAnchor{
		SnapshotID:   hex.EncodeToString(params.SnapshotID[:]),
		TenantKeyID:  hex.EncodeToString(m.TenantKeyID[:]),
		TenantPub:    hex.EncodeToString(m.TenantPub),
		ChainGenesis: hex.EncodeToString(genesis[:]),
	}
	encoded, err := json.MarshalIndent(anchor, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(a.anchorOut, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "created "+anchor.SnapshotID)
	return nil
}

func readAnchor(path string, vault *tenantsnapshot.KeyVault) (tenantsnapshot.Anchor, error) {
	var raw snapshotAnchor
	b, err := os.ReadFile(path)
	if err != nil {
		return tenantsnapshot.Anchor{}, err
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return tenantsnapshot.Anchor{}, fmt.Errorf("anchor: %w", err)
	}
	var a tenantsnapshot.Anchor
	decode := func(field, value string) ([]byte, error) {
		v, err := hex.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("anchor %s: %w", field, err)
		}
		return v, nil
	}
	id, err := decode("snapshot_id", raw.SnapshotID)
	if err != nil || len(id) != 32 {
		return a, errors.New("anchor snapshot_id must be 32 bytes")
	}
	keyID, err := decode("tenant_key_id", raw.TenantKeyID)
	if err != nil || len(keyID) != 32 {
		return a, errors.New("anchor tenant_key_id must be 32 bytes")
	}
	genesis, err := decode("chain_genesis", raw.ChainGenesis)
	if err != nil || len(genesis) != 32 {
		return a, errors.New("anchor chain_genesis must be 32 bytes")
	}
	pub, err := decode("tenant_pub", raw.TenantPub)
	if err != nil {
		return a, err
	}
	copy(a.SnapshotID[:], id)
	copy(a.TenantKeyID[:], keyID)
	copy(a.ChainGenesis[:], genesis)
	a.TenantPub = pub
	dek, err := vault.Load(a.SnapshotID)
	if err != nil {
		return a, err
	}
	a.DEK = dek
	return a, nil
}
