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
package main

import (
	"context"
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
	maxLeases := flags.Int("max-leases", 1024, "the held-lease bound: Puts beyond it are refused (503), bounding the mailbox's resource use")
	snapshotOrders := flags.Bool("snapshot-orders", false, "serve the snapshot order route (/snapshot-orders/). Off by default: the route answers 404 and nothing is stored until the snapshot caller exists (ADR-057)")
	peerRecords := flags.Bool("peer-records", false, "serve the mesh peer record route (/peer-records/, ADR-065 §3): meshed providers PUT records sealed to each other and GET their own. Off by default: the route answers 404 and nothing is stored")
	endpointWarmup := flags.Duration("endpoint-warmup", 6*time.Minute, "with --endpoint-records: a GET for an unknown provider answers 404 only once the mailbox could accept records for this long, and 503 before: the time counts from the first provider list read after a start or an outage, since Agents resend every 300 s (RR10a, RR10c). 0 disables it, for dev only")
	endpointRecords := flags.Bool("endpoint-records", false, "serve the endpoint-record route (/endpoint-records/, ADR-013 amendment §2): providers PUT their signed endpoint records and validators GET them. Off by default: the route answers 404 and nothing is stored")
	sweepSeconds := flags.Int("sweep-secs", 30, "the deletion sweep's cadence in seconds (0 disables the background sweep; the lazy per-Get deletion still runs)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mailbox --chain <json-rpc-endpoint> [--listen addr] [--max-leases n] [--sweep-secs n]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chainEndpoint == "" {
		return errors.New("--chain is required: the mailbox validates against the finalized chain (ADR-045 §4's acceptance rules)")
	}
	if *maxLeases < 1 {
		return errors.New("--max-leases must be at least 1")
	}

	logger := slog.Default()
	rpc, err := blockchainbridge.NewRPCClient(*chainEndpoint, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return fmt.Errorf("chain RPC client: %w", err)
	}
	store := mailbox.NewStore(*maxLeases)
	server := mailbox.NewServer(store, mailbox.NewRPCValidator(rpc), logger)
	if *snapshotOrders {
		server.EnableSnapshotOrders(mailbox.DefaultMaxSnapshotLeases)
	}
	if *peerRecords {
		server.EnablePeerRecords(mailbox.NewRPCValidator(rpc), *maxLeases)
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
		// The live provider list (Verified or Active) is read at a fixed interval;
		// a read that fails keeps the last list (see RefreshProviders).
		source := func() (map[[32]byte]uint8, error) {
			readCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			live, skipped, err := rpc.FinalizedLiveProviders(readCtx)
			if skipped > 0 {
				logger.Warn("mailbox: skipped provider keys that do not decode in the live list", "skipped", skipped)
			}
			// A record is signed with, and filed under, the key the provider
			// signs with now (ADR-049 Amendment 6).
			keys := make(map[[32]byte]uint8, len(live))
			for _, provider := range live {
				keys[provider.Key] = provider.Status
			}
			return keys, err
		}
		recordsStop = make(chan struct{})
		go records.RunProviderRefresh(recordsStop, source)
		logger.Info("mailbox: endpoint-record route on", "max_records", mailbox.MaxEndpointRecords)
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
	errCh := make(chan error, 1)
	go func() {
		logger.Info("mailbox listening", "addr", *listen, "max_leases", *maxLeases, "sweep_secs", *sweepSeconds)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	if *sweepSeconds > 0 {
		go server.RunSweeper(ctx, time.Duration(*sweepSeconds)*time.Second)
	}

	if recordsStop != nil {
		defer close(recordsStop)
	}
	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}
