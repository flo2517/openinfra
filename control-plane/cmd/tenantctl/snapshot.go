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
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
	"github.com/openinfra/network/pkg/tenantsnapshot"
)

const snapshotUsage = `usage: tenantctl snapshot keygen --out <file>
   or: tenantctl snapshot create  --snapshot-key <file> --key <file> --root <file> --vault <dir> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --stream <file> --anchor-out <file>
   or: tenantctl snapshot verify  --anchor <file> --root <file> --vault <dir> --key <file> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,...
   or: tenantctl snapshot restore --anchor <file> --root <file> --vault <dir> --key <file> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --dst <empty dir>
   or: tenantctl snapshot run     --snapshot-key <file> --key <file> --root <file> --vault <dir> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --volume <dir> --archiver <archive-to-file> [--keep-last N]
   or: tenantctl snapshot prune   --key <file> --root <file> --vault <dir> --chain <json-rpc> --index <file> --nodes <account>@<host>:<port>,... --keep-last N [--yes]`

// snapshotAnchor is what a restore needs besides the vault and the nodes. It
// holds identifiers, public values and the chunk count only; the DEK stays
// wrapped in the vault.
type snapshotAnchor struct {
	SnapshotID   string `json:"snapshot_id"`
	TenantKeyID  string `json:"tenant_key_id"`
	TenantPub    string `json:"tenant_pub"`
	ChainGenesis string `json:"chain_genesis"`
	Chunks       uint32 `json:"chunks"`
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
	case "create", "verify", "restore", "run", "prune":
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
		stream, anchorOut, anchorIn, dst, volume, archiver                string
		keepLast                                                          int
		yes, trustRPC                                                     bool
		destroyUnverified                                                 string
	)
	flags := flag.NewFlagSet("tenantctl snapshot "+command, flag.ContinueOnError)
	genesisOpts := genesisFlags(flags)
	flags.SetOutput(stderr)
	flags.StringVar(&snapshotKey, "snapshot-key", "", "the snapshot signing key (`tenantctl snapshot keygen`)")
	flags.StringVar(&keyFile, "key", "", "the storage client key: a keystore or seed file")
	flags.StringVar(&rootFile, "root", "", "the tenant secrets root seed file")
	flags.StringVar(&vaultDir, "vault", "", "the directory of wrapped snapshot keys and the catalog")
	flags.StringVar(&chain, "chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	flags.BoolVar(&trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint")
	flags.StringVar(&index, "index", "", "the local object index")
	flags.StringVar(&nodesFlag, "nodes", "", "storage nodes, comma-separated <account>@<host>:<port>")
	flags.StringVar(&stream, "stream", "", "create: the ARCHIVE_V1 stream to snapshot")
	flags.StringVar(&anchorOut, "anchor-out", "", "create: where to write the anchor")
	flags.StringVar(&anchorIn, "anchor", "", "verify, restore: the anchor written by create")
	flags.StringVar(&dst, "dst", "", "restore: an empty staging directory")
	flags.StringVar(&volume, "volume", "", "run: the directory to back up")
	flags.StringVar(&archiver, "archiver", "", "run: the archive-to-file bridge (agent-snapshot)")
	flags.IntVar(&keepLast, "keep-last", 0, "run: prune to the newest N verified snapshots (only when given); prune: required")
	flags.BoolVar(&yes, "yes", false, "prune: destroy the keys (without it, a dry run)")
	flags.StringVar(&destroyUnverified, "destroy-unverified", "", "run, prune: comma-separated IDs of unverified snapshots whose keys to destroy (named, never automatic)")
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
		"run":     {"snapshot-key", "key", "root", "vault", "chain", "index", "nodes", "volume", "archiver"},
		"prune":   {"key", "root", "vault", "chain", "index", "nodes"},
	}[command]
	for _, name := range required {
		if flags.Lookup(name).Value.String() == "" {
			return fmt.Errorf("missing required flag: --%s", name)
		}
	}
	if command == "prune" && keepLast < 1 {
		return errors.New("prune needs --keep-last N with N of at least 1")
	}
	if command == "create" {
		// Refused here, before anything is uploaded and paid for.
		if _, err := os.Lstat(anchorOut); err == nil {
			return fmt.Errorf("--anchor-out: %s already exists and may be the only pointer to an earlier snapshot; name another file", anchorOut)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("--anchor-out: %w", err)
		}
	}
	keepGiven := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "keep-last" {
			keepGiven = true
		}
	})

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
	root, err := loadTenantRoot(rootFile)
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
	remove := func(ctx context.Context, name string) error {
		failures, err := store.Remove(ctx, name)
		if err != nil {
			return err
		}
		if len(failures) > 0 {
			return failures[0]
		}
		return nil
	}
	chainGenesis := func(ctx context.Context) ([32]byte, error) {
		if keyFile == "" {
			return [32]byte{}, errors.New("the snapshot's chain genesis is pinned to the storage client key: pass --key")
		}
		client, err := tenantclient.NewClient(endpoints[0], seed, &http.Client{Timeout: 15 * time.Second})
		if err != nil {
			return [32]byte{}, err
		}
		return resolveSigningGenesis(ctx, client, keyFile, *genesisOpts, stderr)
	}

	switch command {
	case "create":
		anchor, err := snapshotCreate(ctx, snapshotCreateArgs{
			snapshotKey: snapshotKey, vault: vault, put: put, remove: remove, stream: stream, chainGenesis: chainGenesis,
		})
		if err != nil {
			return err
		}
		if err := writeAnchor(anchorOut, anchor); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "created "+anchor.SnapshotID)
		return nil
	case "verify":
		anchor, _, err := readAnchor(anchorIn, vault)
		if err != nil {
			return err
		}
		if err := tenantsnapshot.Verify(ctx, get, anchor); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "verified")
		return nil
	case "restore":
		anchor, _, err := readAnchor(anchorIn, vault)
		if err != nil {
			return err
		}
		if err := tenantsnapshot.Restore(ctx, get, anchor, dst); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "restored")
		return nil
	case "run", "prune":
		backend := tenantsnapshot.Backend{
			Backup: func(ctx context.Context) (string, json.RawMessage, error) {
				stream, err := archiveVolume(ctx, archiver, volume, tmp)
				if err != nil {
					return "", nil, err
				}
				anchor, err := snapshotCreate(ctx, snapshotCreateArgs{
					snapshotKey: snapshotKey, vault: vault, put: put, remove: remove, stream: stream, chainGenesis: chainGenesis,
				})
				if err != nil {
					return "", nil, err
				}
				raw, err := json.Marshal(anchor)
				return anchor.SnapshotID, raw, err
			},
			Verify: func(ctx context.Context, raw json.RawMessage) error {
				anchor, _, err := anchorFromJSON(raw, vault)
				if err != nil {
					return err
				}
				return tenantsnapshot.Verify(ctx, get, anchor)
			},
			Forget: func(ctx context.Context, raw json.RawMessage) (tenantsnapshot.ErasureReport, error) {
				a, _, err := anchorFromJSON(raw, nil)
				if err != nil {
					return tenantsnapshot.ErasureReport{}, err
				}
				return tenantsnapshot.Forget(ctx, vault, remove, a.SnapshotID, chunksOf(raw))
			},
		}
		opts := tenantsnapshot.Options{
			CatalogPath:       filepath.Join(vaultDir, "catalog.json"),
			LockPath:          filepath.Join(vaultDir, "run.lock"),
			KeepLast:          keepLast,
			Apply:             yes,
			DestroyUnverified: splitLocators(destroyUnverified),
		}
		if command == "run" {
			opts.Apply = keepGiven // an explicit --keep-last is the consent to prune
		}
		var res tenantsnapshot.RunResult
		if command == "run" {
			res, err = tenantsnapshot.Run(ctx, opts, backend)
		} else {
			res, err = tenantsnapshot.PruneRun(ctx, opts, backend)
		}
		printRun(stdout, command, res)
		return err
	default: // keygen is handled above
		return fmt.Errorf("unknown command %q", command)
	}
}

func printRun(w io.Writer, command string, res tenantsnapshot.RunResult) {
	if res.Created != "" {
		fmt.Fprintln(w, "created "+res.Created)
	}
	if res.NoPrune != "" {
		fmt.Fprintln(w, "nothing pruned: "+res.NoPrune)
	}
	for _, id := range res.Unverified {
		fmt.Fprintln(w, "does not verify, kept (destroy only with --destroy-unverified "+id+"): "+id)
	}
	if res.DryRun {
		fmt.Fprintln(w, "dry run: would remove (add --yes to destroy the keys):")
	}
	for _, id := range res.Pruned {
		fmt.Fprintln(w, "  "+id)
	}
	fmt.Fprintf(w, "kept %d\n", res.Kept)
}

// archiveVolume runs the archive bridge on the volume and returns the stream.
func archiveVolume(ctx context.Context, bridge, volume, tmpDir string) ([]byte, error) {
	out := filepath.Join(tmpDir, "stream.bin")
	cmd := exec.CommandContext(ctx, bridge, volume, out)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("archive %s: %w", volume, err)
	}
	defer os.Remove(out)
	return os.ReadFile(out)
}

// chunksOf reads the chunk count the anchor recorded at create.
func chunksOf(raw json.RawMessage) uint32 {
	var a snapshotAnchor
	_ = json.Unmarshal(raw, &a)
	return a.Chunks
}

type snapshotCreateArgs struct {
	snapshotKey  string
	vault        *tenantsnapshot.KeyVault
	put          tenantsnapshot.ObjectPut
	remove       func(context.Context, string) error
	stream       any
	chainGenesis func(context.Context) ([32]byte, error)
}

// snapshotCreate seals and uploads one snapshot and returns its anchor. The
// stream is a file path (create) or the bytes read from one (run).
func snapshotCreate(ctx context.Context, a snapshotCreateArgs) (snapshotAnchor, error) {
	var stream []byte
	switch s := a.stream.(type) {
	case string:
		b, err := os.ReadFile(s)
		if err != nil {
			return snapshotAnchor{}, err
		}
		stream = b
	case []byte:
		stream = s
	default:
		return snapshotAnchor{}, errors.New("snapshot stream must be a path or bytes")
	}
	key, err := loadCompositeKey(a.snapshotKey)
	if err != nil {
		return snapshotAnchor{}, err
	}
	defer key.Wipe()
	genesis, err := a.chainGenesis(ctx)
	if err != nil {
		return snapshotAnchor{}, fmt.Errorf("read the chain genesis: %w", err)
	}
	var params tenantsnapshot.CreateParams
	params.Key = key
	params.ChainGenesis = genesis
	params.Consistency = 1 // CRASH: the archive is a crash-consistent copy
	for _, field := range []*[32]byte{&params.SnapshotID, &params.DEK, &params.CommitSalt} {
		if _, err := rand.Read(field[:]); err != nil {
			return snapshotAnchor{}, err
		}
	}
	m, err := tenantsnapshot.Create(ctx, a.vault, a.put, params, stream)
	if err != nil {
		return snapshotAnchor{}, forgetFailedCreate(ctx, a, err)
	}
	return snapshotAnchor{
		SnapshotID:   hex.EncodeToString(params.SnapshotID[:]),
		TenantKeyID:  hex.EncodeToString(m.TenantKeyID[:]),
		TenantPub:    hex.EncodeToString(m.TenantPub),
		ChainGenesis: hex.EncodeToString(genesis[:]),
		Chunks:       uint32(len(m.Chunks)),
	}, nil
}

// failedCreateCleanup bounds the cleanup after a failed create.
const failedCreateCleanup = 2 * time.Minute

// forgetFailedCreate erases the key of a snapshot whose upload failed and
// removes the objects that upload may have stored, so their storage deposits
// are released. It returns the error to report, naming what is still left.
func forgetFailedCreate(ctx context.Context, a snapshotCreateArgs, err error) error {
	var failed *tenantsnapshot.CreateFailed
	if !errors.As(err, &failed) {
		return err
	}
	id := hex.EncodeToString(failed.SnapshotID[:])
	// An interrupt is one way a create fails, and it has already ended ctx: the
	// cleanup gets its own time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failedCreateCleanup)
	defer cancel()
	// An object the upload never reached is not something left behind.
	remove := func(ctx context.Context, name string) error {
		if err := a.remove(ctx, name); !errors.Is(err, tenantobjects.ErrNoSuchObject) {
			return err
		}
		return nil
	}
	rep, ferr := tenantsnapshot.Forget(ctx, a.vault, remove, failed.SnapshotID, failed.Chunks)
	if ferr != nil {
		return fmt.Errorf("%w; erasing snapshot %s also failed: %v", err, id, ferr)
	}
	if len(rep.ObjectsFailed) > 0 {
		return fmt.Errorf("%w; snapshot %s: its key is erased, but these objects are not removed everywhere (`tenantctl object prune` tries again): %s",
			err, id, strings.Join(rep.ObjectsFailed, ", "))
	}
	return fmt.Errorf("%w; snapshot %s: its key is erased and the objects it stored are removed (`tenantctl object prune` clears a copy a node did not confirm)", err, id)
}

// writeAnchor writes the anchor to a new file. An existing file is refused,
// not replaced: it may be the only pointer to an earlier snapshot. The upload
// is already done when this runs, so an error carries the whole anchor, which
// holds no secret: without it the uploaded snapshot could not be read again.
func writeAnchor(path string, anchor snapshotAnchor) error {
	encoded, err := json.MarshalIndent(anchor, "", "  ")
	if err != nil {
		return err
	}
	failed := func(err error) error {
		return fmt.Errorf("snapshot %s is uploaded, but its anchor is not written: %w\nsave this anchor to a file, it is the only pointer to the snapshot:\n%s",
			anchor.SnapshotID, err, encoded)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return failed(err)
	}
	_, err = f.Write(append(encoded, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return failed(err)
	}
	return nil
}

// readAnchor loads an anchor file and the snapshot's DEK from the vault.
func readAnchor(path string, vault *tenantsnapshot.KeyVault) (tenantsnapshot.Anchor, snapshotAnchor, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return tenantsnapshot.Anchor{}, snapshotAnchor{}, err
	}
	return anchorFromJSON(b, vault)
}

// anchorFromJSON decodes an anchor. With a vault it also loads the DEK; with a
// nil vault it decodes the identifiers only (used by forget, which erases).
func anchorFromJSON(b []byte, vault *tenantsnapshot.KeyVault) (tenantsnapshot.Anchor, snapshotAnchor, error) {
	var raw snapshotAnchor
	if err := json.Unmarshal(b, &raw); err != nil {
		return tenantsnapshot.Anchor{}, raw, fmt.Errorf("anchor: %w", err)
	}
	var a tenantsnapshot.Anchor
	decode := func(field, value string, want int) ([]byte, error) {
		v, err := hex.DecodeString(value)
		if err != nil || len(v) != want {
			return nil, fmt.Errorf("anchor %s must be %d bytes", field, want)
		}
		return v, nil
	}
	id, err := decode("snapshot_id", raw.SnapshotID, 32)
	if err != nil {
		return a, raw, err
	}
	keyID, err := decode("tenant_key_id", raw.TenantKeyID, 32)
	if err != nil {
		return a, raw, err
	}
	genesis, err := decode("chain_genesis", raw.ChainGenesis, 32)
	if err != nil {
		return a, raw, err
	}
	pub, err := hex.DecodeString(raw.TenantPub)
	if err != nil {
		return a, raw, fmt.Errorf("anchor tenant_pub: %w", err)
	}
	copy(a.SnapshotID[:], id)
	copy(a.TenantKeyID[:], keyID)
	copy(a.ChainGenesis[:], genesis)
	a.TenantPub = pub
	if vault != nil {
		dek, err := vault.Load(a.SnapshotID)
		if err != nil {
			return a, raw, err
		}
		a.DEK = dek
	}
	return a, raw, nil
}
