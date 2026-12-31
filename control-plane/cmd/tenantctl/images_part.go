package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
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
	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/imagelayers"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// layersPartInfoDomain is the HPKE info domain of the image-layers part (ADR-077 Amendment 1).
// It is the Rust side's LAYERS_INFO_DOMAIN, NUL included.
const layersPartInfoDomain = "openinfra-image-layers-part-v1\x00"

// layersPartInfo is the HPKE info of one lease's part: the domain, the genesis hash, then the
// lease id little-endian. The Agent opens with the same bytes.
func layersPartInfo(genesis [32]byte, leaseID uint64) []byte {
	info := make([]byte, 0, len(layersPartInfoDomain)+32+8)
	info = append(info, layersPartInfoDomain...)
	info = append(info, genesis[:]...)
	return binary.LittleEndian.AppendUint64(info, leaseID)
}

// publishPartUsage is the command's usage text.
const publishPartUsage = `usage:
   tenantctl images publish-part --wallet <seed> --key <storage key> --index <file> --root <file> --chain <json-rpc> --lease <id> --list <push-layers --out file> --nodes <account>@<host>:<port>,... --mailbox <url>[,<url>...] [--mailbox-ca <file>[,<file>...]] [--ttl <duration>]

  Reads the layer list that push-layers wrote, grants the lease's Agent read access to those
  objects, seals the part to the provider's published key, signs it as the consumer, and PUTs it
  to each mailbox at /envelopes/<lease>/image-layers. The part's grant lasts for the lease, up to 24 hours.`

// runPublishPart dispatches `tenantctl images publish-part`.
func runPublishPart(args []string, stdout, stderr io.Writer) error {
	var wallet, key, index, root, chain, lease, list, nodesRaw, mailboxRaw, mailboxCA string
	var ttl time.Duration
	var trustRPC bool
	flags := flag.NewFlagSet("tenantctl images publish-part", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&wallet, "wallet", "", "the tenant's 32-byte Ed25519 seed file (the lease's consumer, the signer)")
	flags.StringVar(&key, "key", "", "the storage client key: a keystore or seed file of its own, not the wallet")
	flags.StringVar(&index, "index", "", "the local object index; losing it loses the layers")
	flags.StringVar(&root, "root", "", "the tenant secrets root seed file")
	flags.StringVar(&chain, "chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	flags.BoolVar(&trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning)")
	flags.StringVar(&lease, "lease", "", "the lease id the part is for")
	flags.StringVar(&list, "list", "", "the layer list push-layers wrote with --out")
	flags.StringVar(&nodesRaw, "nodes", "", "storage nodes that hold the layers, comma-separated <account>@<host>:<port>")
	flags.StringVar(&mailboxRaw, "mailbox", "", "mailbox base URLs to PUT the part to, comma-separated")
	flags.StringVar(&mailboxCA, "mailbox-ca", "", "with https:// mailboxes: the PEM certificate of each mailbox, one file or one per mailbox in order")
	flags.DurationVar(&ttl, "ttl", defaultGrantTTL, "how long the part's grant lasts, up to the lease's end")
	genesisOpts := genesisFlags(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	required := map[string]string{"wallet": wallet, "key": key, "index": index, "root": root, "chain": chain, "lease": lease, "list": list, "nodes": nodesRaw, "mailbox": mailboxRaw}
	for name, value := range required {
		if value == "" {
			fmt.Fprintln(stderr, publishPartUsage)
			return fmt.Errorf("missing required flag: --%s", name)
		}
	}
	leaseID, err := strconv.ParseUint(lease, 10, 64)
	if err != nil {
		return fmt.Errorf("--lease: %q is not a lease id", lease)
	}
	// Each https mailbox is trusted only through its own --mailbox-ca, before anything is signed or sent.
	mailboxClientsByURL, err := mailboxClients(mailboxRaw, mailboxCA)
	if err != nil {
		return err
	}

	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: publish-part takes one endpoint")
	}
	if err := checkChainTrust(endpoints, trustRPC, stderr); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The layer list, from push-layers: one object name per layer digest.
	raw, err := os.ReadFile(list)
	if err != nil {
		return fmt.Errorf("read --list: %w", err)
	}
	var pushed struct {
		Layers            []imagelayers.LayerEntry `json:"layers"`
		CanonicalManifest *imagelayers.LayerEntry  `json:"canonical_manifest"`
	}
	if err := json.Unmarshal(raw, &pushed); err != nil {
		return fmt.Errorf("--list is not a push-layers list: %w", err)
	}
	if len(pushed.Layers) == 0 {
		return errors.New("--list names no layers")
	}
	names := make([]string, 0, len(pushed.Layers))
	digestOf := make(map[string]string, len(pushed.Layers))
	for _, layer := range pushed.Layers {
		if len(layer.Objects) == 0 {
			return fmt.Errorf("layer %s has no stored object", layer.Digest)
		}
		// LY12: the part names one object per layer. A layer stored as several would be read from
		// its first object only and fail its digest on every read, so it is refused before signing.
		if err := checkOneObject(layer.Digest, len(layer.Objects)); err != nil {
			return err
		}
		names = append(names, layer.Objects[0])
		digestOf[layer.Objects[0]] = layer.Digest
	}
	// The canonical manifest is one more object in the grant: the Agent reads it by its digest,
	// from the same part as the layers (ADR-077, section 1).
	if pushed.CanonicalManifest != nil {
		if err := checkOneObject(pushed.CanonicalManifest.Digest, len(pushed.CanonicalManifest.Objects)); err != nil {
			return err
		}
		names = append(names, pushed.CanonicalManifest.Objects[0])
		digestOf[pushed.CanonicalManifest.Objects[0]] = pushed.CanonicalManifest.Digest
	}
	if len(names) > tenantobjects.MaxGrantBlobs {
		return fmt.Errorf("a part names %d layers; the most one grant holds is %d", len(names), tenantobjects.MaxGrantBlobs)
	}

	var nodes []tenantobjects.NodeAddress
	for _, value := range splitLocators(nodesRaw) {
		address, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		// LY12: the Agent refuses a host name, so it is refused here before anything is signed.
		if err := checkIPHost(value, address.HostPort); err != nil {
			return err
		}
		nodes = append(nodes, address)
	}
	if len(nodes) == 0 || len(nodes) > 8 {
		return errors.New("--nodes names 1 to 8 storage nodes")
	}

	seed, err := loadWalletSeed(wallet)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	consumerKey := ed25519.NewKeyFromSeed(seed)
	storageSeed, err := loadWalletSeed(key)
	if err != nil {
		return err
	}
	storageKey := ed25519.NewKeyFromSeed(storageSeed)
	zeroBytes(storageSeed)

	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	// The genesis is pinned as every signing command pins it (genesis_pin.go).
	client, err := tenantclient.NewClient(endpoints[0], seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := resolveSigningGenesis(ctx, client, wallet, *genesisOpts, stderr)
	if err != nil {
		return err
	}
	// The lease must be this tenant's, and the part goes to its provider. After a key change the wallet acts for the
	// lease's account, read at the same finalized head as the lease (ADR-045 Amendment 12); the part is signed by the
	// key in force.
	head, err := client.FinalizedHead(ctx)
	if err != nil {
		return err
	}
	account, err := client.AccountAt(ctx, head)
	if err != nil {
		return err
	}
	leaseView, err := tenantobjects.Registry{RPC: rpc}.LeaseAt(ctx, leaseID, head)
	if err != nil {
		return err
	}
	if leaseView.Consumer != account {
		return fmt.Errorf("lease %d belongs to account %x, not to --wallet: no part made", leaseID, leaseView.Consumer)
	}
	if ttl <= 0 || ttl > tenantobjects.MaxGrantLifetime {
		return fmt.Errorf("--ttl must be above 0 and %s at most", tenantobjects.MaxGrantLifetime)
	}
	if ttl > leaseView.Remaining {
		ttl = leaseView.Remaining
	}
	if ttl <= 0 {
		return fmt.Errorf("lease %d has no time left", leaseID)
	}

	// The storage grant: the same key and reader the `object grant` command uses.
	mldsaSeed, err := compositesig.ReadSeedFile(grantSeedPath(key))
	if err != nil {
		return fmt.Errorf("%s: run `tenantctl object grant-key --key %s` first: %w", grantSeedPath(key), key, err)
	}
	grantKey, err := tenantobjects.NewGrantKey(storageKey, mldsaSeed)
	zeroBytes(mldsaSeed)
	if err != nil {
		return err
	}
	defer grantKey.Wipe()

	config := tenantobjects.Config{IndexPath: index, Key: storageKey, Keys: tenantobjects.Registry{RPC: rpc}}
	config.Root, err = tenantsecrets.LoadRoot(root)
	if err != nil {
		return err
	}
	store, err := tenantobjects.Open(config)
	if err != nil {
		return err
	}
	terms := tenantobjects.GrantTerms{
		Reader:   leaseView.Reader,
		Lease:    leaseID,
		Genesis:  genesis,
		NotAfter: time.Now().Add(ttl),
	}
	grant, objects, err := store.Delegate(names, grantKey, terms)
	if err != nil {
		return err
	}
	defer func() {
		for i := range objects {
			objects[i].Zero()
		}
	}()
	if len(objects) != len(names) {
		return fmt.Errorf("the grant covers %d of %d layers: some layers are not in the index", len(objects), len(names))
	}

	// The part: the grant, the nodes, and for each layer where its blob is and how to open it.
	encodedGrant, err := proto.Marshal(grant)
	if err != nil {
		return fmt.Errorf("encode the grant: %w", err)
	}
	type wireNode struct {
		Account string `json:"account"`
		Address string `json:"address"`
	}
	type wireLayer struct {
		Digest   string `json:"digest"`
		Blob     string `json:"blob"`
		ObjectID string `json:"object_id"`
		Key      string `json:"key"`
		Size     uint64 `json:"size"`
	}
	part := struct {
		Grant        string      `json:"grant"`
		NotAfterUnix uint64      `json:"not_after_unix"`
		Nodes        []wireNode  `json:"nodes"`
		Layers       []wireLayer `json:"layers"`
	}{
		Grant:        hex.EncodeToString(encodedGrant),
		NotAfterUnix: uint64(terms.NotAfter.Unix()),
	}
	for _, node := range nodes {
		part.Nodes = append(part.Nodes, wireNode{Account: hex.EncodeToString(node.Account[:]), Address: node.HostPort})
	}
	for _, object := range objects {
		digest, ok := digestOf[object.Name]
		if !ok {
			return fmt.Errorf("the grant names object %q, which is not in --list", object.Name)
		}
		// The part has one blob and one key a layer, for every node it names.
		blob, dataKey, ok := object.Shared()
		if !ok {
			return fmt.Errorf("object %q has a different ciphertext on each holder, which a layer part cannot carry", object.Name)
		}
		part.Layers = append(part.Layers, wireLayer{
			Digest:   digest,
			Blob:     hex.EncodeToString(blob[:]),
			ObjectID: hex.EncodeToString(object.ObjectID[:]),
			Key:      hex.EncodeToString(dataKey[:]),
			Size:     object.Size,
		})
	}
	plain, err := json.Marshal(part)
	if err != nil {
		return fmt.Errorf("encode the part: %w", err)
	}

	// Sealed to the provider's published key, under the part's own info.
	encryptionKey, found, err := client.EncryptionKey(ctx, leaseView.Provider)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: provider %x (lease %d)", tenantclient.ErrNoEncryptionKey, leaseView.Provider, leaseID)
	}
	publicKey, err := hybridkem.NewPublicKey(encryptionKey)
	if err != nil {
		return fmt.Errorf("the provider's published encryption key is malformed: %w", err)
	}
	sealed, err := hybridkem.Seal(publicKey, layersPartInfo(genesis, leaseID), plain)
	if err != nil {
		return fmt.Errorf("seal the layer part: %w", err)
	}

	// Signed by the consumer, then PUT to each mailbox.
	frame := envelopesig.SignLayersFrame(consumerKey, genesis, leaseID, part.NotAfterUnix, sealed)
	signature := envelopesig.SignLayersPut(consumerKey, genesis, leaseID, frame)
	httpClient := &http.Client{Timeout: 15 * time.Second}
	failed := false
	for _, mailbox := range splitLocators(mailboxRaw) {
		client := httpClient
		if own, ok := mailboxClientsByURL[mailbox]; ok {
			client = own
		}
		status, err := putLayersPart(ctx, client, mailbox, leaseID, frame, signature)
		if err != nil {
			fmt.Fprintf(stdout, "%s: %v\n", mailbox, err)
			failed = true
			continue
		}
		fmt.Fprintf(stdout, "%s: HTTP %d\n", mailbox, status)
		if status < 200 || status >= 300 {
			failed = true
		}
	}
	if failed {
		return errors.New("a mailbox refused the layer part")
	}
	fmt.Fprintf(stdout, "published the layer part of lease %d: %d layer(s), %d node(s), until %s\n",
		leaseID, len(objects), len(nodes), terms.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// putLayersPart PUTs one frame to one mailbox's image-layers route (ADR-077 Amendment 1, LY2).
func putLayersPart(ctx context.Context, client *http.Client, locator string, leaseID uint64, frame, signature []byte) (int, error) {
	base := strings.TrimRight(locator, "/")
	url := fmt.Sprintf("%s/envelopes/%d/%s", base, leaseID, "image-layers")
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(frame))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set(envelopesig.SignatureHeader, hex.EncodeToString(signature))
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode, nil
}

// checkOneObject refuses a layer stored as more than one object (LY12).
func checkOneObject(digest string, objects int) error {
	if objects > 1 {
		return fmt.Errorf("layer %s is stored as %d objects; a part names one object per layer", digest, objects)
	}
	return nil
}

// checkIPHost refuses a node whose host is a name, not an IP address (LY12): the Agent refuses
// those, so the part would fail on every read.
func checkIPHost(value, hostPort string) error {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil || net.ParseIP(host) == nil {
		return fmt.Errorf("node %q: the host must be an IP address; the Agent refuses a host name", value)
	}
	return nil
}
