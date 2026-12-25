package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/imagelayers"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const imagesUsage = `usage:
   or: tenantctl images publish-part --wallet <seed> --key <storage key> --index <file> --root <file> --chain <json-rpc> --lease <id> --list <file> --nodes <account>@<host>:<port>,... --mailbox <url>
   or: tenantctl images push-layers --layers <dir> --index <file> --root <file> --key <file> --chain <json-rpc> --nodes <account>@<host>:<port>,... --out <manifest.json>

  --layers holds one file per layer, named by its digest's 64 lowercase hex characters.
  Each file is hashed before anything is written. A layer over 256 MiB is refused before any upload.
  Losing --index loses the stored layers, even with --root (ADR-068 §5).`

// layerFileName is a layer file's name: its digest's 64 lowercase hex characters.
var layerFileName = regexp.MustCompile(`^[a-f0-9]{64}$`)

// runImages dispatches `tenantctl images push-layers` (ADR-077 slice L1, tenant side).
func runImages(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "publish-part" {
		return runPublishPart(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "push-layers" {
		fmt.Fprintln(stderr, imagesUsage)
		return errors.New("an `images` command is required: push-layers or publish-part")
	}
	var layersDir, index, root, key, chain, nodesRaw, out, configPath, manifestPath string
	var trustRPC bool
	flags := flag.NewFlagSet("tenantctl images push-layers", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&layersDir, "layers", "", "a directory of layer files, each named by its digest's hex")
	flags.StringVar(&index, "index", "", "the local object index; losing it loses the layers")
	flags.StringVar(&root, "root", "", "the tenant secrets root seed file")
	flags.StringVar(&key, "key", "", "the storage client key: a seed file")
	flags.StringVar(&chain, "chain", "", "the chain's JSON-RPC endpoint")
	flags.BoolVar(&trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning)")
	flags.StringVar(&nodesRaw, "nodes", "", "storage nodes, comma-separated <account>@<host>:<port>")
	flags.StringVar(&out, "out", "", "where to write the layer list (JSON)")
	flags.StringVar(&configPath, "config", "", "the image config blob; with --manifest, its canonical manifest is written (ADR-077 K1)")
	flags.StringVar(&manifestPath, "manifest", "", "where to write the canonical image manifest (needs --config)")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	for name, value := range map[string]string{"layers": layersDir, "index": index, "root": root, "key": key, "chain": chain, "nodes": nodesRaw, "out": out} {
		if value == "" {
			return fmt.Errorf("missing required flag: --%s", name)
		}
	}

	layers, err := layersFromDir(layersDir)
	if err != nil {
		return err
	}
	if (configPath == "") != (manifestPath == "") {
		return errors.New("--config and --manifest go together")
	}
	var configLayer *imagelayers.Layer
	if configPath != "" {
		digest, err := fileSHA256(configPath)
		if err != nil {
			return err
		}
		configLayer = &imagelayers.Layer{Digest: digest, Path: configPath}
	}
	seed, err := loadWalletSeed(key)
	if err != nil {
		return err
	}
	clientKey := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)

	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: `images push-layers` takes one endpoint")
	}
	if err := checkChainTrust(endpoints, trustRPC, stderr); err != nil {
		return err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	secrets, err := tenantsecrets.LoadRoot(root)
	if err != nil {
		return err
	}
	store, err := tenantobjects.Open(tenantobjects.Config{
		IndexPath: index,
		Root:      secrets,
		Key:       clientKey,
		Keys:      tenantobjects.Registry{RPC: rpc},
	})
	if err != nil {
		return err
	}
	var nodes []string
	for _, value := range splitLocators(nodesRaw) {
		if _, err := tenantobjects.ParseNodeAddress(value); err != nil {
			return err
		}
		nodes = append(nodes, value)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pushed := layers
	var order []string // the layer digests in the config's order, a digest repeated where the config repeats it
	if configLayer != nil {
		if err := checkConfigDiffIDs(configPath); err != nil {
			return err
		}
		diffIDs, err := configDiffIDs(configPath)
		if err != nil {
			return err
		}
		// The layers are checked by value and put in the image's order before anything is pushed.
		ordered, err := orderLayersByDiffIDs(layers, diffIDs)
		if err != nil {
			return err
		}
		for _, layer := range ordered {
			order = append(order, layer.Digest)
		}
		for _, layer := range leftOutLayers(layers, ordered) {
			fmt.Fprintf(stderr, "left out: %s is not named by --config, so it is not part of the image\n", layer.Digest)
		}
		total, err := unpackedTotal(ordered)
		if err != nil {
			return err
		}
		if warning := unpackedWarning(total); warning != "" {
			fmt.Fprintln(stderr, warning)
		}
		entries, err := entryCount(ordered)
		if err != nil {
			return err
		}
		if warning := entriesWarning(entries); warning != "" {
			fmt.Fprintln(stderr, warning)
		}
		pushed = append([]imagelayers.Layer{*configLayer}, uniqueLayers(ordered)...)
	}
	manifest, err := imagelayers.PushLayers(ctx, objectStoreAdapter{store: store}, pushed, nodes)
	if err != nil {
		return err
	}
	if configLayer != nil {
		digest, err := writeCanonicalManifestOrdered(manifestPath, manifest, configLayer.Digest, order)
		if err != nil {
			return err
		}
		// The config blob stays in the list: the Agent reads it with the layers, from the
		// same part, so publish-part must name it too (the spec carries only the manifest digest).
		// PL1: the digest of the exact bytes written, which is the digest the Agent checks.
		// The bytes are stored on the same nodes before the list is written, so a failed upload
		// leaves no list and no part can be published from it (ADR-077, section 1).
		entry, err := imagelayers.PushManifest(ctx, objectStoreAdapter{store: store}, manifestPath, digest, nodes)
		if err != nil {
			return err
		}
		manifest.CanonicalManifest = &entry
		if _, err := fmt.Fprintf(stdout, "canonical manifest %s digest %s\n", manifestPath, digest); err != nil {
			return err
		}
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "stored %d layer(s); manifest written to %s\n", len(manifest.Layers), out)
	return err
}

// layersFromDir lists the layer files in dir, each named by its digest.
func layersFromDir(dir string) ([]imagelayers.Layer, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var layers []imagelayers.Layer
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !layerFileName.MatchString(entry.Name()) {
			continue
		}
		layers = append(layers, imagelayers.Layer{
			Digest: "sha256:" + entry.Name(),
			Path:   filepath.Join(dir, entry.Name()),
		})
	}
	if len(layers) == 0 {
		return nil, fmt.Errorf("--layers %s holds no layer files named by a 64-character sha256 hex digest", dir)
	}
	return layers, nil
}

// objectStoreAdapter lets imagelayers write through the tenant object store.
type objectStoreAdapter struct {
	store *tenantobjects.Store
}

// Put stores one object, with one ciphertext on every holder: the layer part
// has one blob and one key a layer (ADR-080 Amendment 1). Node failures that the store did not turn into an
// error are not reported here; `tenantctl object audit` shows them.
func (a objectStoreAdapter) Put(ctx context.Context, name string, source io.Reader, nodes []string, replace bool) error {
	addresses := make([]tenantobjects.NodeAddress, 0, len(nodes))
	for _, value := range nodes {
		address, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		addresses = append(addresses, address)
	}
	_, err := a.store.PutShared(ctx, name, source, addresses, replace)
	return err
}

// fileSHA256 returns the sha256 digest of a file's bytes.
func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// writeCanonicalManifest writes the canonical manifest for the pushed config
// and layers, and returns the digest of the exact bytes written. Layers keep
// their order. An image copied from elsewhere gets a new digest here, because the
// Agent accepts only this byte form (ADR-077 K1). The bytes end without a newline
// (PL1): the Agent's canonical form has none, so any other byte form is refused.
func writeCanonicalManifest(path string, pushed imagelayers.Manifest, configDigest string) (string, error) {
	var order []string
	for _, entry := range pushed.Layers[1:] {
		order = append(order, entry.Digest)
	}
	return writeCanonicalManifestOrdered(path, pushed, configDigest, order)
}

// writeCanonicalManifestOrdered writes the canonical manifest with its layers in order: each
// digest of order is one position, so a layer the image repeats is listed at each of them.
func writeCanonicalManifestOrdered(path string, pushed imagelayers.Manifest, configDigest string, order []string) (string, error) {
	var configSize int64
	for _, entry := range pushed.Layers {
		if entry.Digest == configDigest {
			configSize = entry.Size
		}
	}
	config := imagelayers.Descriptor{MediaType: "application/vnd.docker.container.image.v1+json", Size: configSize, Digest: configDigest}
	entries := make(map[string]imagelayers.LayerEntry, len(pushed.Layers))
	for _, entry := range pushed.Layers {
		entries[entry.Digest] = entry
	}
	var layers []imagelayers.Descriptor
	for _, digest := range order {
		entry, ok := entries[digest]
		if !ok {
			return "", fmt.Errorf("imagelayers: layer %s is not in the pushed manifest", digest)
		}
		layers = append(layers, imagelayers.Descriptor{MediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip", Size: entry.Size, Digest: entry.Digest})
	}
	bytes, err := imagelayers.CanonicalManifest("application/vnd.docker.distribution.manifest.v2+json", config, layers)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes)
	if err := os.WriteFile(path, bytes, 0o600); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// checkConfigDiffIDs refuses an image config that names no rootfs.diff_ids. Each id is matched
// to a layer by value, in order, by orderLayersByDiffIDs before anything is pushed.
func checkConfigDiffIDs(configPath string) error {
	diffIDs, err := configDiffIDs(configPath)
	if err != nil {
		return err
	}
	if len(diffIDs) == 0 {
		return errors.New("--config names no rootfs.diff_ids; Docker would refuse the image on the provider")
	}
	return nil
}
