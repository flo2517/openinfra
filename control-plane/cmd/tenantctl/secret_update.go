package main

// `tenantctl secret-update` (ADR-051 §4, Stage 2): seal a new value of one
// deploy-time secret to the provider's key, sign the update twice (the lease
// consumer's wallet signature for the mailbox, and the tenant's composite TSI
// signature for the Agent), and PUT it to one mailbox.
//
//	tenantctl secret-update --wallet <seed> --tsi-seed <file> --chain <json-rpc> \
//	    --mailbox <url> --lease-id <n> [--provider <hex32>] --secret-name <name> \
//	    --value-file <file> --version <n> --not-after <block>
//
// The value is sealed to the provider's published encryption key (HPKE X-Wing,
// info from secretupdate.Info), so it never reaches the mailbox or the chain in
// clear. The mailbox authenticates the PUT as the lease consumer and keeps the
// newest version; the Agent verifies the TSI signature, the deadline and the
// version before it opens anything (ADR-051 §4). Prints the mailbox's HTTP
// status and exits 0 only on a 2xx.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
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

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/secretupdate"
	"github.com/openinfra/network/pkg/tenantclient"
)

// MaxSecretValueBytes is ADR-051 Q2's per-value bound.
const MaxSecretValueBytes = 64 * 1024

// secretUpdateRequest is what buildSecretUpdate produces: the sealed envelope,
// both signatures and the wire fields the mailbox PUT carries.
type secretUpdateRequest struct {
	SecretID      [32]byte
	Version       uint64
	NotAfterBlock uint64
	Envelope      []byte
	ConsumerSig   []byte
	TSISig        []byte
}

// buildSecretUpdate seals value to the provider and signs the update. It holds
// no network state, so it is testable on its own.
func buildSecretUpdate(
	genesis [32]byte,
	leaseID uint64,
	secretName string,
	version, notAfterBlock uint64,
	value []byte,
	providerEncKey *hybridkem.PublicKey,
	consumerKey ed25519.PrivateKey,
	tsiKey *compositesig.PrivateKey,
) (secretUpdateRequest, error) {
	if len(value) == 0 || len(value) > MaxSecretValueBytes {
		return secretUpdateRequest{}, fmt.Errorf("the secret value must be 1 to %d bytes", MaxSecretValueBytes)
	}
	sid := secretupdate.SecretID(secretName)
	info := secretupdate.Info(genesis, leaseID, sid, version)
	envelope, err := hybridkem.Seal(providerEncKey, info, value)
	if err != nil {
		return secretUpdateRequest{}, fmt.Errorf("seal the value to the provider: %w", err)
	}
	tsiSig, err := secretupdate.Sign(tsiKey, genesis, leaseID, sid, version, notAfterBlock, envelope)
	if err != nil {
		return secretUpdateRequest{}, fmt.Errorf("sign the update with the TSI: %w", err)
	}
	// The consumer signature covers the TSI signature too (ADR-051 Stage 2 note).
	return secretUpdateRequest{
		SecretID:      sid,
		Version:       version,
		NotAfterBlock: notAfterBlock,
		Envelope:      envelope,
		ConsumerSig:   secretupdate.SignConsumer(consumerKey, genesis, leaseID, sid, version, notAfterBlock, envelope, tsiSig),
		TSISig:        tsiSig,
	}, nil
}

// secretUpdatePath is the mailbox's surface for one (lease, secret).
func secretUpdatePath(leaseID uint64, sid [32]byte) string {
	return "/secret-updates/" + strconv.FormatUint(leaseID, 10) + "/" + hex.EncodeToString(sid[:])
}

// putSecretUpdate PUTs one signed update to the mailbox and returns the status.
func putSecretUpdate(ctx context.Context, client *http.Client, mailboxURL string, leaseID uint64, req secretUpdateRequest) (int, error) {
	url := strings.TrimRight(mailboxURL, "/") + secretUpdatePath(leaseID, req.SecretID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(req.Envelope))
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Content-Type", "application/octet-stream")
	httpReq.Header.Set("X-OpenInfra-Secret-Version", strconv.FormatUint(req.Version, 10))
	httpReq.Header.Set("X-OpenInfra-Secret-Not-After", strconv.FormatUint(req.NotAfterBlock, 10))
	httpReq.Header.Set("X-OpenInfra-Consumer-Signature", hex.EncodeToString(req.ConsumerSig))
	httpReq.Header.Set("X-OpenInfra-Secret-TSI-Signature", hex.EncodeToString(req.TSISig))
	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func runSecretUpdate(args []string) error {
	flags := flag.NewFlagSet("tenantctl secret-update", flag.ExitOnError)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file (the lease's consumer; signs for the mailbox)")
	tsiPath := flags.String("tsi-seed", "", "the tenant's 64-byte composite TSI seed file (ADR-050 §1; signs for the Agent)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list (binds the genesis and reads the provider's key)")
	mailboxURL := flags.String("mailbox", "", "the mailbox base URL")
	leaseID := flags.Uint64("lease-id", 0, "the lease id the update binds to")
	providerHex := flags.String("provider", "", "the lease's provider account, 32 bytes as hex (its published encryption key seals the value)")
	secretName := flags.String("secret-name", "", "the secret's name, as it was deployed")
	valuePath := flags.String("value-file", "", "the new value, raw bytes (at most 64 KiB)")
	version := flags.Uint64("version", 0, "the new version, strictly greater than the one the Agent last applied")
	notAfter := flags.Uint64("not-after", 0, "the block number after which the Agent must refuse this update")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint whose answers are not verified against finalized headers (ADR-062 §4 Stage A)")
	mailboxCA := flags.String("mailbox-ca", "", "with an https:// --mailbox: the PEM certificate of that mailbox (required there)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl secret-update --wallet <seed> --tsi-seed <file> --chain <json-rpc> --mailbox <url> --lease-id <n> [--provider <hex32>] --secret-name <name> --value-file <file> --version <n> --not-after <block>")
		flags.PrintDefaults()
	}
	genesisOpts := genesisFlags(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	var missing []string
	for name, v := range map[string]string{"--wallet": *walletPath, "--tsi-seed": *tsiPath, "--chain": *chainRPC, "--mailbox": *mailboxURL, "--secret-name": *secretName, "--value-file": *valuePath} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if *leaseID == 0 {
		missing = append(missing, "--lease-id")
	}
	if *version == 0 {
		missing = append(missing, "--version")
	}
	if *notAfter == 0 {
		missing = append(missing, "--not-after")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	// SG144: an https mailbox is trusted only through its own --mailbox-ca, before anything is read or sent.
	mailboxClientsByURL, err := mailboxClients(*mailboxURL, *mailboxCA)
	if err != nil {
		return err
	}
	// --provider is optional: the provider is taken from the lease on chain, and the
	// flag only cross-checks it (SV2).
	var providerCheck []byte
	if *providerHex != "" {
		decoded, err := hex.DecodeString(strings.TrimPrefix(*providerHex, "0x"))
		if err != nil || len(decoded) != 32 {
			return errors.New("--provider must be 32 bytes as hex")
		}
		providerCheck = decoded
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	tsiSeed, err := compositesig.ReadCompositeSeedFile(*tsiPath)
	if err != nil {
		return fmt.Errorf("read the TSI seed: %w", err)
	}
	defer zeroBytes(tsiSeed)
	tsiKey, err := compositesig.NewPrivateKey(compositesig.Composite65, tsiSeed)
	if err != nil {
		return fmt.Errorf("the TSI seed: %w", err)
	}
	value, err := readValueFile(*valuePath)
	if err != nil {
		return err
	}
	defer zeroBytes(value)

	chainEndpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(chainEndpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(chainEndpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The genesis is pinned the same way as the other signing commands (EF4): the
	// signatures bind the checked genesis, and a mismatch with the wallet's pin refuses.
	genesis, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr)
	if err != nil {
		return fmt.Errorf("the signatures bind the chain's genesis: %w", err)
	}
	// Every chain read is pinned to one finalized head (SV5): the lease, the deadline
	// check and the provider's key all describe the same block.
	headHash, err := client.FinalizedHead(ctx)
	if err != nil {
		return fmt.Errorf("read the finalized head: %w", err)
	}
	head, err := finalizedHeadNumberAt(ctx, client, headHash)
	if err != nil {
		return err
	}
	// The lease is read at that head (SV2): the wallet must be its consumer,
	// the lease must be Active and not past its end (SV4), and the provider is the lease's own.
	lease, leaseFound, err := client.LeaseAt(ctx, *leaseID, headHash)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", *leaseID, err)
	}
	if !leaseFound {
		return fmt.Errorf("lease %d does not exist at the finalized head: no update is sent", *leaseID)
	}
	consumerKey := ed25519.NewKeyFromSeed(seed)
	if lease.State != leaseStateActive {
		return fmt.Errorf("lease %d is not active (state %d): no update is sent", *leaseID, lease.State)
	}
	if head >= uint64(lease.End) {
		return fmt.Errorf("lease %d ended at block %d, the finalized head is %d: no update is sent", *leaseID, lease.End, head)
	}
	// After a key change the wallet acts for the lease's account at the same head (ADR-045 Amendment 12); the PUT is
	// signed by the key in force.
	account, err := client.AccountAt(ctx, headHash)
	if err != nil {
		return err
	}
	if lease.Consumer != account {
		return errors.New("the wallet is not this lease's consumer: no update is sent")
	}
	if providerCheck != nil && !bytes.Equal(providerCheck, lease.Provider[:]) {
		return errors.New("--provider is not this lease's provider: no update is sent")
	}
	providerID := lease.Provider
	// The deadline is a real block: after the finalized head, and within a bounded window.
	if *notAfter <= head {
		return fmt.Errorf("--not-after %d is at or behind the finalized head %d: no update is sent", *notAfter, head)
	}
	if *notAfter-head > secretUpdateMaxWindowBlocks {
		return fmt.Errorf("--not-after %d is more than %d blocks past the finalized head %d: no update is sent", *notAfter, secretUpdateMaxWindowBlocks, head)
	}
	encBytes, found, err := client.EncryptionKeyAt(ctx, providerID, headHash)
	if err != nil {
		return fmt.Errorf("read the provider's encryption key: %w", err)
	}
	if !found {
		return errors.New("the provider has no published encryption key: a value cannot be sealed to it")
	}
	providerKey, err := hybridkem.NewPublicKey(encBytes)
	if err != nil {
		return fmt.Errorf("the provider's encryption key: %w", err)
	}

	req, err := buildSecretUpdate(genesis, *leaseID, *secretName, *version, *notAfter, value, providerKey, consumerKey, tsiKey)
	if err != nil {
		return err
	}
	httpClient := client.HTTPClient()
	if mailbox, ok := mailboxClientsByURL[*mailboxURL]; ok {
		httpClient = mailbox
	}
	status, err := putSecretUpdate(ctx, httpClient, *mailboxURL, *leaseID, req)
	if err != nil {
		return fmt.Errorf("put the secret update: %w", err)
	}
	fmt.Printf("HTTP %d\n", status)
	if status < 200 || status >= 300 {
		return fmt.Errorf("the mailbox refused the secret update (HTTP %d)", status)
	}
	return nil
}

// leaseStateActive is the lease state byte of an Active lease (pallet-lease).
const leaseStateActive = 1

// secretUpdateMaxWindowBlocks bounds how far past the finalized head a SecretUpdate's
// deadline may lie (SV3): a deadline far ahead would keep an old update usable for long.
const secretUpdateMaxWindowBlocks = 14400

// finalizedHeadNumberAt reads the block number of the given finalized head hash.
func finalizedHeadNumberAt(ctx context.Context, client *tenantclient.Client, hash string) (uint64, error) {
	header, err := client.RPC().HeaderAt(ctx, hash)
	if err != nil {
		return 0, fmt.Errorf("read the finalized header: %w", err)
	}
	number, err := strconv.ParseUint(strings.TrimPrefix(header.Number, "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("the finalized header's number: %w", err)
	}
	return number, nil
}

// readValueFile reads the value, refusing a file over the limit before reading it
// (the size is checked first, and the read itself is bounded).
func readValueFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read the value file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("read the value file: %w", err)
	}
	if info.Size() > MaxSecretValueBytes {
		return nil, fmt.Errorf("the value file is over %d bytes", MaxSecretValueBytes)
	}
	value, err := io.ReadAll(io.LimitReader(file, MaxSecretValueBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the value file: %w", err)
	}
	if len(value) > MaxSecretValueBytes {
		zeroBytes(value)
		return nil, fmt.Errorf("the value file is over %d bytes", MaxSecretValueBytes)
	}
	return value, nil
}
