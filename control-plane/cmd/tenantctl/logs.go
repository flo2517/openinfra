package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/providerkey"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
)

// runLogs reads a lease's sealed log batches from a directory of *.sealed files,
// verifies them, and prints the records of one stream. It reports the verified
// coverage and never claims the log is complete (ADR-053 Amendment 4).
func runLogs(args []string) error {
	flags := flag.NewFlagSet("tenantctl logs", flag.ContinueOnError)
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint, or a comma-separated list tried in order")
	trustRPC := flags.Bool("trust-rpc", false, "accept an RPC endpoint that is not HTTPS (see checkChainTrust)")
	leaseID := flags.Uint64("lease-id", 0, "the lease whose logs to read")
	batchesDir := flags.String("batches", "", "directory of sealed batch files (*.sealed) from the sink")
	statementPath := flags.String("statement", "", "the provider's key statement file")
	pinPath := flags.String("pin", "", "the file that pins the provider's composite key on first use")
	keystorePath := flags.String("observation-keystore", "", "the tenant's observation keystore (tenantctl keystore observation)")
	streamName := flags.String("stream", "stdout", "stdout or stderr")
	acceptChangedKey := flags.Bool("accept-changed-key", false, "accept a provider key that differs from the pinned one (only after a rotation you expect)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" || *leaseID == 0 || *batchesDir == "" || *statementPath == "" || *pinPath == "" || *keystorePath == "" {
		return errors.New("missing required flags: --chain, --lease-id, --batches, --statement, --pin, --observation-keystore")
	}
	stream, err := logStream(*streamName)
	if err != nil {
		return err
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Reads only: the client never signs, so a zero seed stands in (as in status).
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return fmt.Errorf("chain client: %w", err)
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	lease, found, err := client.Lease(ctx, *leaseID)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", *leaseID, err)
	}
	if !found {
		return fmt.Errorf("lease %d is not on this chain", *leaseID)
	}
	chainKey, found, err := client.ProviderEd25519(ctx, lease.Provider)
	if err != nil {
		return fmt.Errorf("read the provider's key: %w", err)
	}
	if !found {
		return fmt.Errorf("provider of lease %d is not registered on this chain", *leaseID)
	}

	statementBlob, err := os.ReadFile(*statementPath)
	if err != nil {
		return fmt.Errorf("read the key statement: %w", err)
	}
	statement, err := providerkey.Decode(statementBlob)
	if err != nil {
		return err
	}
	composite, err := providerkey.Verify(statement, chainKey, genesis)
	if err != nil {
		return fmt.Errorf("key statement: %w", err)
	}
	if err := providerkey.CheckPin(*pinPath, composite, *acceptChangedKey); err != nil {
		return err
	}

	observationKey, err := loadObservationKey(*keystorePath)
	if err != nil {
		return err
	}

	batches, err := readSealedBatches(*batchesDir, *leaseID, stream)
	if err != nil {
		return err
	}
	return printVerifiedLogs(os.Stdout, observationKey, genesis, composite, batches, time.Now())
}

// printVerifiedLogs opens the batches in order, prints the records, and reports the
// verified coverage. A break stops the read: the batches after it are not shown.
func printVerifiedLogs(out io.Writer, key *hybridkem.PrivateKey, genesis [32]byte, signer []byte, batches []observationbatch.Sealed, now time.Time) error {
	var chain observationbatch.Chain
	var breakErr error
	for _, sealed := range batches {
		opened, err := chain.Accept(key, genesis, signer, sealed)
		if err != nil {
			breakErr = fmt.Errorf("batch starting at sequence %d: %w", sealed.Header.FirstSequence, err)
			break
		}
		for _, record := range opened.Records {
			fmt.Fprintf(out, "%d\t%s\n", record.Sequence, record.Payload)
		}
	}
	from, fromStart, started := chain.Coverage()
	last, receivedAtMs, hasRecords := chain.Verified()
	switch {
	case !started:
		fmt.Fprintln(out, "no batch verified: nothing is known about this stream")
	case fromStart:
		fmt.Fprintf(out, "verified from sequence %d through %d\n", from, last)
	default:
		fmt.Fprintf(out, "verified from sequence %d, nothing known before it, through %d\n", from, last)
	}
	if hasRecords {
		age := now.Sub(time.UnixMilli(int64(receivedAtMs))).Round(time.Second)
		fmt.Fprintf(out, "last verified record was received %s ago; the log is not claimed to be complete\n", age)
	}
	return breakErr
}

// readSealedBatches reads the lease's batches of one stream from dir, sorted by
// first sequence. Files that belong to another lease or stream are skipped.
func readSealedBatches(dir string, leaseID uint64, stream observationbatch.Stream) ([]observationbatch.Sealed, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read the batches directory: %w", err)
	}
	var out []observationbatch.Sealed
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sealed") {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		sealed, err := observationbatch.UnmarshalSealed(blob)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if sealed.Header.LeaseID == leaseID && sealed.Header.Stream == stream {
			out = append(out, sealed)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Header.FirstSequence < out[j].Header.FirstSequence })
	return out, nil
}

func logStream(name string) (observationbatch.Stream, error) {
	switch name {
	case "stdout":
		return observationbatch.StreamStdout, nil
	case "stderr":
		return observationbatch.StreamStderr, nil
	default:
		return 0, fmt.Errorf("--stream must be stdout or stderr, got %q", name)
	}
}
