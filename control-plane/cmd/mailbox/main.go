// Command mailbox runs an ADR-045 §4 mailbox (issue #229 slice 2): the
// untrusted delivery channel that carries workload-spec envelopes between a
// tenant and the chosen Provider Agent. Anyone may run one -- the tenant
// itself, a Portal, a stranger; the envelope's confidentiality and
// integrity come from HPKE + the on-chain commitment, never from the
// channel (the mailbox sees ciphertext and size only, and its only power is
// to withhold -- which the Agent's DeploymentTimeout abandonment covers).
//
// Two operations over HTTP (internal/mailbox):
//
//	PUT /envelopes/{lease_id}   PutEnvelope -- accepted only for a lease
//	                            that exists in finalized state, is not
//	                            confirmed, is not terminal, and has no
//	                            envelope yet; bounded to 256 KiB; AND
//	                            carrying the lease consumer's signature
//	                            (X-OpenInfra-Consumer-Signature: the
//	                            runtime's MultiSignature shape over
//	                            sha256(domain || genesis || lease_id ||
//	                            sha256(envelope)) -- ADR-045 Amendment 1:
//	                            first-write-wins from anyone became
//	                            consumer-signed only).
//	GET /envelopes/{lease_id}   GetEnvelope -- 200 with the envelope, 404
//	                            when nothing is held, 410 when the envelope
//	                            was deleted at confirmation/terminal.
//
// The mailbox needs a chain endpoint (JSON-RPC) to validate Puts against
// finalized Leases + DeployConfirmations (the consumer it verifies the
// signature against comes from the same Leases read), the chain's genesis
// (the signature's cross-chain-replay binding), and to run its deletion
// sweep -- it holds no keys, signs nothing, and has no authority over the
// chain.
//
//	mailbox --chain http://127.0.0.1:9944 [--listen 127.0.0.1:8081]
//	        [--max-leases 1024] [--sweep-secs 30]
//	        [--tls-listen 0.0.0.0:8443 --tls-cert <pem> --tls-key <pem>]
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/mailbox"
	"github.com/openinfra/network/internal/pki"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "mailbox:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("mailbox", flag.ExitOnError)
	chainEndpoint := flags.String("chain", "", "the chain's JSON-RPC endpoint (required): the mailbox validates PutEnvelope against finalized Leases + DeployConfirmations and sweeps deletions through it")
	listen := flags.String("listen", "127.0.0.1:8081", "the listen address (the safe default is loopback; a public mailbox binds externally at the operator's choice)")
	tlsListen := flags.String("tls-listen", "", "a second listen address, served over TLS 1.3 with --tls-cert and --tls-key: validators and Agents reach the endpoint-record route through it. The same routes stay on --listen")
	tlsCert := flags.String("tls-cert", "", "with --tls-listen: the PEM certificate chain, with Ed25519 keys only (ADR-048)")
	tlsKey := flags.String("tls-key", "", "with --tls-listen: the certificate's PEM private key")
	maxLeases := flags.Int("max-leases", 1024, "the held-lease bound: Puts beyond it are refused (503), bounding the mailbox's resource use")
	imageLayers := flags.Bool("image-layers", false, "serve the image-layers route (/envelopes/{lease_id}/image-layers, ADR-077). Off by default: the route answers 404 and nothing is stored")
	logGrants := flags.Bool("log-grants", false, "serve the log-grant route (/envelopes/{lease_id}/log-grant, ADR-068 Amendment 2). Off by default: the route answers 404 and nothing is stored")
	logGrantLeases := flags.Int("log-grants-max-leases", 1024, "with --log-grants: the log-grant store's held-lease bound. Puts beyond it are refused (503)")
	logGrantsPerConsumer := flags.Int("log-grants-per-consumer", 16, "with --log-grants: the parts one consumer account may hold at once (429 past it)")
	maxHeldBytes := flags.Int("max-held-bytes", mailbox.DefaultMaxHeldBytes, "the byte budget shared by every store but the endpoint and lease endpoint records. Puts beyond it are refused (503)")
	putsPerSource := flags.Int("puts-per-source", mailbox.DefaultPutsPerSourcePerMinute, "the PUTs one source address may send in a minute (429 past it); 0 removes the limit, for a mailbox behind a proxy that limits on its own")
	unprovenPuts := flags.Int("unproven-puts-per-source", mailbox.DefaultUnprovenPutsPerSourcePerMinute, "the PUTs without a valid signature of the lease's customer that one source address may send in a minute (429 past it); 0 removes the limit, for a mailbox behind a proxy that limits on its own")
	leaseLookups := flags.Int("lease-lookups-per-second", mailbox.DefaultLeaseLookupsPerSecond, "how many leases the mailbox reads from the chain in a second to check PUTs, for all sources together (503 past it); 0 removes the limit")
	chainCache := flags.Duration("chain-cache", 3*time.Second, "how long a lease read from the chain is reused by the requests that follow; 0 reads every time")
	layersLeases := flags.Int("layers-max-leases", 1024, "the image-layers store's held-lease bound (ADR-077 LY6b): a part lasts for the whole lease, so this defaults to the spec store's bound. Puts beyond it are refused (503)")
	layersPerConsumer := flags.Int("layers-per-consumer", 16, "the image-layers parts one consumer account may hold at once (ADR-077 LY6b): a consumer past it is refused (429)")
	secretsLeases := flags.Int("secrets-max-leases", mailbox.DefaultMaxSecretLeases, "the secret update store's held-lease bound (ADR-051 §4). Puts beyond it are refused (503)")
	secretsBytes := flags.Int("secrets-max-bytes", mailbox.DefaultMaxSecretBytes, "the secret update store's bound on the bytes held for all leases. Puts beyond it are refused (503). One lease may hold 8 times this divided by --secrets-max-leases, and never less than 16 secrets of 64 KiB")
	secretsPerConsumer := flags.Int("secrets-bytes-per-consumer", mailbox.DefaultMaxSecretBytesPerConsumer, "the secret update bytes one consumer account may hold at once (429 past it)")
	snapshotOrders := flags.Bool("snapshot-orders", false, "serve the snapshot order route (/snapshot-orders/). Off by default: the route answers 404 and nothing is stored until the snapshot caller exists (ADR-057)")
	snapshotReturns := flags.Bool("snapshot-returns", false, "serve the snapshot return route (/snapshot-returns/, ADR-057 Amendment 8). Off by default: the route answers 404 and nothing is stored until the Agent sends returns. It needs the chain RPC")
	snapshotReturnsMaxLeases := flags.Int("snapshot-returns-max-leases", mailbox.DefaultMaxSnapshotReturnLeases, "with --snapshot-returns: how many leases the return route holds records for in all (at least 4). One provider's share is a quarter of this at most")
	snapshotReturnsPerProvider := flags.Int("snapshot-returns-leases-per-provider", mailbox.DefaultSnapshotReturnLeasesPerProvider, "with --snapshot-returns: how many leases one provider may hold return places for at once (from 1 up to a quarter of --snapshot-returns-max-leases). The byte budget stays the real limit")
	snapshotOrdersHighest := flags.String("snapshot-orders-highest", "", "with --snapshot-orders: the file that keeps each lease's highest sequence across restarts. Required with --snapshot-orders: a restart must not reopen a sequence that was used")
	peerRecords := flags.Bool("peer-records", false, "serve the mesh peer record route (/peer-records/, ADR-065 §3): meshed providers PUT records sealed to each other and GET their own. Refused signatures are limited by source address, so no proxy may sit in front. Off by default: the route answers 404 and nothing is stored")
	endpointWarmup := flags.Duration("endpoint-warmup", 6*time.Minute, "with --endpoint-records: a GET for an unknown provider answers 404 only once the mailbox could accept that provider's record for this long, and 503 before: the time counts from the first provider list read that has it, after a start, an outage, a join or a key rotation, since Agents resend every 300 s (RR10a, RR10c, RR15). 0 disables it, for dev only")
	signerStatements := flags.Bool("signer-statements", false, "with --endpoint-records: serve the signer statement route (/signer-statements/, ADR-052 amendment 2): providers PUT their signed statement that they enforce image signers, and tenants GET it before payment. Off by default")
	endpointRecords := flags.Bool("endpoint-records", false, "serve the endpoint-record route (/endpoint-records/, ADR-013 amendment §2): providers PUT their signed endpoint records and validators GET them. Off by default: the route answers 404 and nothing is stored")
	storageRecords := flags.Bool("storage-records", false, "serve the storage node record routes (/storage-records, ADR-068 Amendment 3): providers PUT their signed records and tenants GET and list them. Off by default. --endpoint-warmup also sets how long after a start or an outage a list says it is incomplete")
	leaseRecords := flags.Bool("lease-records", false, "serve the signed lease endpoint record route (/lease-endpoint-records/, ADR-069 Amendment 3): Agents PUT their signed record for each lease, registered gateways GET it signed. Off by default: the route answers 404 and nothing is stored. Needs --lease-mailbox-id")
	leaseMailboxID := flags.String("lease-mailbox-id", "", "with --lease-records: the public base URL this mailbox is served at, exactly as gateways and Agents are configured to name it (normalised to lower case, no final slash). Gateways sign it into every read")
	leaseDevHTTP := flags.Bool("lease-dev-http", false, "with --lease-records: serve the signed read over plain http to a loopback connection only. Dev only; production is https. Not behind a proxy on this machine: a proxy that ends TLS makes every request look loopback, so expose --tls-listen instead")
	ingressDecls := flags.Bool("ingress-declarations", false, "serve the declaration route (/envelopes/{lease_id}/ingress/{slot}, ADR-069 Amendment 5, 3a): a tenant's signed route declarations for its gateways, in four slots per lease. Off by default: the route answers 404 and nothing is stored")
	ingressLeases := flags.Int("ingress-max-leases", 1024, "with --ingress-declarations: the declaration store's held-lease bound. Puts beyond it are refused (503)")
	ingressPerConsumer := flags.Int("ingress-per-consumer", 16, "with --ingress-declarations: the leases one consumer account may hold declarations for at once (429 past it)")
	sweepSeconds := flags.Int("sweep-secs", 30, "the deletion sweep's cadence in seconds (0 disables the background sweep; the lazy per-Get deletion still runs)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mailbox --chain <json-rpc-endpoint> [--listen addr] [--max-leases n] [--sweep-secs n] [--tls-listen addr --tls-cert file --tls-key file]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := checkIngressSweep(*ingressDecls, *sweepSeconds); err != nil {
		return err
	}
	if *chainEndpoint == "" {
		return errors.New("--chain is required: the mailbox validates against the finalized chain (ADR-045 §4's acceptance rules)")
	}
	if *maxLeases < 1 {
		return errors.New("--max-leases must be at least 1")
	}

	var tlsConfig *tls.Config
	if *tlsListen != "" {
		var err error
		if tlsConfig, err = loadTLSConfig(*tlsCert, *tlsKey); err != nil {
			return err
		}
	} else if *tlsCert != "" || *tlsKey != "" {
		return errors.New("--tls-cert and --tls-key need --tls-listen: nothing would be served over TLS")
	}

	if *signerStatements && !*endpointRecords {
		return errors.New("--signer-statements needs --endpoint-records: it admits the same provider keys")
	}

	logger := slog.Default()
	rpc, err := blockchainbridge.NewRPCClient(*chainEndpoint, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("chain RPC client: %w", err)
	}
	store := mailbox.NewStore(*maxLeases)
	validator := mailbox.NewRPCValidator(rpc)
	if err := validator.SetLeaseLookupLimit(*leaseLookups); err != nil {
		return fmt.Errorf("--lease-lookups-per-second: %w", err)
	}
	server := mailbox.NewServer(store, mailbox.NewCachingValidator(validator, *chainCache), logger)
	if *ingressDecls {
		if err := server.ConfigureIngress(*ingressLeases, *ingressPerConsumer); err != nil {
			return err
		}
	}
	if *imageLayers {
		if err := server.ConfigureLayers(*layersLeases, *layersPerConsumer); err != nil {
			return err
		}
	}
	if *logGrants {
		if err := server.ConfigureLogGrants(*logGrantLeases, *logGrantsPerConsumer); err != nil {
			return err
		}
	}
	if err := server.ConfigureSecretUpdates(*secretsLeases, *secretsBytes, *secretsPerConsumer); err != nil {
		return err
	}
	if err := server.ConfigureByteBudget(*maxHeldBytes); err != nil {
		return err
	}
	if err := server.ConfigureUnprovenPutLimit(*unprovenPuts); err != nil {
		return fmt.Errorf("--unproven-puts-per-source: %w", err)
	}
	if err := server.ConfigurePutLimit(*putsPerSource); err != nil {
		return err
	}
	if *snapshotOrders {
		if *snapshotOrdersHighest == "" {
			return errors.New("--snapshot-orders needs --snapshot-orders-highest: the highest sequence per lease must survive a restart")
		}
		if err := server.EnableSnapshotOrdersDurable(mailbox.DefaultMaxSnapshotLeases, *snapshotOrdersHighest); err != nil {
			return err
		}
	}
	if *snapshotReturns {
		genesisCtx, genesisCancel := context.WithTimeout(context.Background(), 30*time.Second)
		genesis, err := chainGenesis(genesisCtx, rpc)
		genesisCancel()
		if err != nil {
			return fmt.Errorf("read the chain genesis for the snapshot returns: %w", err)
		}
		if *snapshotReturnsMaxLeases < 4 {
			return errors.New("--snapshot-returns-max-leases must be at least 4")
		}
		returnsChain, err := mailbox.NewRouteValidator(rpc, *leaseLookups)
		if err != nil {
			return err
		}
		server.EnableSnapshotReturns(returnsChain, genesis, *snapshotReturnsMaxLeases)
		if err := server.ConfigureSnapshotReturnLeasesPerProvider(*snapshotReturnsPerProvider); err != nil {
			return err
		}
	}
	if *leaseRecords {
		if *leaseMailboxID == "" {
			return errors.New("--lease-records needs --lease-mailbox-id: the signed read names the mailbox")
		}
		// LM3: without a TLS listener and without the dev flag, every signed read gets 403.
		if !*leaseDevHTTP && *tlsListen == "" {
			return errors.New("--lease-records needs --tls-listen (with --tls-cert and --tls-key): the signed read is https only outside --lease-dev-http")
		}
		genesisCtx, genesisCancel := context.WithTimeout(context.Background(), 30*time.Second)
		genesis, err := chainGenesis(genesisCtx, rpc)
		genesisCancel()
		if err != nil {
			return fmt.Errorf("read the chain genesis for the lease records: %w", err)
		}
		leases := server.EnableLeaseEndpointRecords(mailbox.NewRPCValidator(rpc), genesis, mailbox.DefaultMaxLeasesPerProvider, mailbox.DefaultMaxLeaseRecords)
		if err := leases.SetLeaseMailboxID(*leaseMailboxID, !*leaseDevHTTP); err != nil {
			return fmt.Errorf("--lease-mailbox-id: %w", err)
		}
		logger.Info("mailbox: lease endpoint record route on", "https_required", !*leaseDevHTTP)
	}
	if *peerRecords {
		peerChain, err := mailbox.NewRouteValidator(rpc, *leaseLookups)
		if err != nil {
			return err
		}
		server.EnablePeerRecords(peerChain, *maxLeases)
		logger.Info("mailbox: peer record route on", "max_recipients", *maxLeases)
	}
	var recordsStop chan struct{}
	if *endpointRecords {
		genesisCtx, genesisCancel := context.WithTimeout(context.Background(), 30*time.Second)
		genesisHex, err := rpc.BlockHash(genesisCtx, 0)
		genesisCancel()
		if err != nil {
			return fmt.Errorf("read the chain genesis for the endpoint records: %w", err)
		}
		genesisBytes, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
		if err != nil || len(genesisBytes) != 32 {
			return fmt.Errorf("the chain genesis %q is not a 32-byte hash", genesisHex)
		}
		var genesis [32]byte
		copy(genesis[:], genesisBytes)
		records := server.EnableEndpointRecords(genesis)
		records.SetWarmup(*endpointWarmup)
		if *signerStatements {
			server.EnableSignerStatements(genesis)
			logger.Info("mailbox: signer statement route on")
		}
		// The live provider list (Verified or Active) is read at a fixed interval;
		// a read that fails keeps the last list (see RefreshProviders).
		source := func() (mailbox.ProviderList, error) {
			readCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			list, err := rpc.FinalizedLiveList(readCtx)
			if list.Skipped > 0 {
				logger.Warn("mailbox: skipped provider keys that do not decode in the live list", "skipped", list.Skipped)
			}
			if err != nil {
				return mailbox.ProviderList{}, err
			}
			// A record is signed with the key the account has in force now, and is filed under the account, with
			// the counter of that key (ADR-049 Amendment 6). The list carries the head it was read at.
			entries := make(map[[32]byte]mailbox.ProviderEntry, len(list.Live))
			for account, provider := range list.Live {
				entries[account] = mailbox.ProviderEntry{Present: provider.Key, Rotations: provider.Rotations, Status: provider.Status}
			}
			return mailbox.ProviderList{Head: list.Head, Entries: entries}, nil
		}
		recordsStop = make(chan struct{})
		go records.RunProviderRefresh(recordsStop, source)
		logger.Info("mailbox: endpoint-record route on", "max_records", mailbox.MaxEndpointRecords)
	}

	if *storageRecords {
		genesisCtx, genesisCancel := context.WithTimeout(context.Background(), 30*time.Second)
		genesis, err := chainGenesis(genesisCtx, rpc)
		genesisCancel()
		if err != nil {
			return fmt.Errorf("read the chain genesis for the storage records: %w", err)
		}
		records := server.EnableStorageRecords(genesis)
		records.SetWarmup(*endpointWarmup)
		source := func() (mailbox.StorageProviderList, error) {
			readCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			list, err := rpc.FinalizedLiveList(readCtx)
			if list.Skipped > 0 {
				logger.Warn("mailbox: skipped provider keys that do not decode in the live list", "skipped", list.Skipped)
			}
			if err != nil {
				return mailbox.StorageProviderList{}, err
			}
			providers := make(map[[32]byte]mailbox.StorageProvider, len(list.Live))
			for account, provider := range list.Live {
				providers[account] = mailbox.StorageProvider{Status: provider.Status, Key: provider.Key}
			}
			return mailbox.StorageProviderList{Head: list.Head, Providers: providers}, nil
		}
		storageStop := make(chan struct{})
		defer close(storageStop)
		go records.RunProviderRefresh(storageStop, source)
		logger.Info("mailbox: storage record routes on", "max_records", mailbox.MaxStorageRecords)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// MR1: a slow client cannot hold a connection open for ever. The bodies
		// are bounded (256 KiB) and the connections are short-lived by design
		// (the Agent polls; the tenant Puts once per lease), so these bounds are
		// generous for honest use.
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	errCh := make(chan error, 2)
	tlsServer := &http.Server{
		Addr:              *tlsListen,
		Handler:           httpServer.Handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: httpServer.ReadHeaderTimeout,
		ReadTimeout:       httpServer.ReadTimeout,
		WriteTimeout:      httpServer.WriteTimeout,
		IdleTimeout:       httpServer.IdleTimeout,
		MaxHeaderBytes:    httpServer.MaxHeaderBytes,
	}
	if tlsConfig != nil {
		go func() {
			logger.Info("mailbox listening over TLS", "addr", *tlsListen)
			if err := tlsServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("--tls-listen: %w", err)
			}
		}()
	}
	go func() {
		logger.Info("mailbox listening", "addr", *listen, "max_leases", *maxLeases, "sweep_secs", *sweepSeconds)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if *sweepSeconds > 0 {
		go server.RunSweeper(ctx, time.Duration(*sweepSeconds)*time.Second)
	}

	if recordsStop != nil {
		defer close(recordsStop)
	}
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(tlsServer.Shutdown(shutdownCtx), httpServer.Shutdown(shutdownCtx))
	}
}

// loadTLSConfig reads the mailbox's certificate. A key ADR-048 does not allow is
// refused here, since every OpenInfra client would refuse it at the handshake.
func loadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("--tls-listen needs --tls-cert and --tls-key")
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load the mailbox's TLS certificate: %w", err)
	}
	for _, der := range certificate.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parse the mailbox's TLS certificate: %w", err)
		}
		if _, ok := parsed.PublicKey.(ed25519.PublicKey); !ok {
			return nil, fmt.Errorf("the certificate %q in --tls-cert has a %T key, not Ed25519 (ADR-048)", parsed.Subject, parsed.PublicKey)
		}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
		Certificates:     []tls.Certificate{certificate},
	}, nil
}

// chainGenesis reads the chain's genesis block hash as 32 bytes (the signed records bind it).
func chainGenesis(ctx context.Context, rpc *blockchainbridge.RPCClient) ([32]byte, error) {
	var genesis [32]byte
	genesisHex, err := rpc.BlockHash(ctx, 0)
	if err != nil {
		return genesis, err
	}
	b, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
	if err != nil || len(b) != 32 {
		return genesis, fmt.Errorf("the chain genesis %q is not a 32-byte hash", genesisHex)
	}
	copy(genesis[:], b)
	return genesis, nil
}

// checkIngressSweep refuses --ingress-declarations with --sweep-secs 0 (LH42): with no background
// sweep, an ended lease's frames leave only when somebody reads a slot that still holds one (LH21).
func checkIngressSweep(declarations bool, sweepSeconds int) error {
	if declarations && sweepSeconds == 0 {
		return errors.New("--ingress-declarations needs the background sweep: refuse --sweep-secs 0 with it (an ended lease's declarations would wait for a read)")
	}
	return nil
}
