package main

// tenantctl abandon: a tenant's own tool for a lease that never started. Anyone may abandon it at the
// deployment timeout; the call is signed by the tenant's wallet and changes no money rule.
//
//	tenantctl abandon --wallet <seed> --chain <rpc> --lease <id> [--database-dir <dir>] [--genesis ...] [--yes]
//
// abandon reads the finalized chain first. Before the deployment timeout it refuses, with the block
// and an approximate time it can be sent. A lease whose deployment was confirmed cannot be
// abandoned. A lease that is already released reads as done, so running it twice is safe. It prints
// what the release does before it asks for confirmation. The escrow is not returned by this call:
// the tenant claims it afterwards with the escrow refund (see the output).

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/pkg/tenantclient"
)

// approxBlockSeconds is the chain's slot time, used only to phrase an estimate of the wait.
const approxBlockSeconds = 3

type leaseAbandonRequest struct {
	wallet   string
	chain    string
	trustRPC bool
	lease    uint64
	yes      bool
	genesis  genesisOptions
	// databaseDir, when set, names the managed database of the lease: its deposit is reported.
	databaseDir string
}

// runAbandon is `tenantctl abandon`.
func runAbandon(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	req, err := parseLeaseAbandon(args, stderr)
	if err != nil {
		return err
	}
	return runLeaseAbandon(context.Background(), req, stdin, stdout)
}

func parseLeaseAbandon(args []string, stderr io.Writer) (leaseAbandonRequest, error) {
	var req leaseAbandonRequest
	fs := flag.NewFlagSet("abandon", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var lease string
	fs.StringVar(&req.wallet, "wallet", "", "tenant wallet seed (the consumer)")
	fs.StringVar(&req.chain, "chain", "", "chain RPC endpoint")
	fs.BoolVar(&req.trustRPC, "trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	fs.StringVar(&req.databaseDir, "database-dir", "", "the database directory of the lease, if it is a managed database: its deposit is reported")
	fs.StringVar(&lease, "lease", "", "lease id (u64)")
	fs.BoolVar(&req.yes, "yes", false, "sign without asking for confirmation (scripts)")
	genesisOpts := genesisFlags(fs)
	if err := fs.Parse(args); err != nil {
		return req, err
	}
	req.genesis = *genesisOpts
	var missing []string
	for name, value := range map[string]string{"--wallet": req.wallet, "--chain": req.chain, "--lease": lease} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return req, fmt.Errorf("abandon: missing %s", strings.Join(missing, ", "))
	}
	id, err := strconv.ParseUint(lease, 10, 64)
	if err != nil {
		return req, fmt.Errorf("--lease: %w", err)
	}
	req.lease = id
	return req, nil
}

// leaseAbandonDecision says whether abandon may be sent now, from the state read at the finalized head.
// It returns nil when it may be sent, and a reason otherwise.
func leaseAbandonDecision(state blockchainbridge.UnstartedLeaseState, leaseID uint64, escrowHeld bool) error {
	if !state.Found {
		return errDone
	}
	if state.Confirmed {
		return errors.New("the provider confirmed the deployment, so the lease is not unstarted and cannot be abandoned")
	}
	// IL68: while the escrow is still held, the tenant gets it back in one call from the stop: it
	// returns the deposit and the escrow together and burns nothing. An abandon would leave the escrow
	// to be claimed later, so it is refused and the stop is named, with the block it is free from.
	if escrowHeld {
		return fmt.Errorf("the escrow is still held: run `tenantctl stop --wallet <seed> --chain <rpc> --lease-id %d` from block %d (finalized head %d); it returns the deposit and the escrow together and burns nothing, and an abandon would leave the escrow to be claimed later",
			leaseID, blockchainbridge.UnstartedStopFreeBlock(state), state.Head)
	}
	due := blockchainbridge.UnstartedAbandonBlock(state)
	if state.Head < due {
		left := due - state.Head
		return fmt.Errorf("too early: abandon is allowed from block %d (finalized head %d, %d blocks to go, about %s from now)",
			due, state.Head, left, approxWait(left))
	}
	return nil
}

// errDone marks a lease whose scheduling record is already gone: nothing to do, not a failure.
var errDone = errors.New("already released: nothing to abandon")

// approxWait phrases a number of blocks as an estimate of time.
func approxWait(blocks uint64) string {
	seconds := blocks * approxBlockSeconds
	switch {
	case seconds < 120:
		return fmt.Sprintf("%d seconds", seconds)
	case seconds < 7200:
		return fmt.Sprintf("%d minutes", seconds/60)
	default:
		return fmt.Sprintf("%.1f hours", float64(seconds)/3600)
	}
}

func runLeaseAbandon(ctx context.Context, req leaseAbandonRequest, stdin io.Reader, stdout io.Writer) error {
	if err := checkChainFlag(req.chain, req.trustRPC); err != nil {
		return err
	}
	if err := checkDatabaseDirOfLease(req.databaseDir, req.lease); err != nil {
		return err
	}
	seed, err := loadWalletSeed(req.wallet)
	if err != nil {
		return fmt.Errorf("load wallet: %w", err)
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewClient(req.chain, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	genesis, err := resolveSigningGenesis(ctx, client, req.wallet, req.genesis, os.Stderr)
	if err != nil {
		return err
	}
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	state, err := blockchainbridge.ReadUnstartedLease(ctx, client.RPC(), req.lease)
	if err != nil {
		return fmt.Errorf("read lease %d at the finalized head: %w", req.lease, err)
	}
	escrow, escrowFound, err := blockchainbridge.FinalizedEscrowView(ctx, client.RPC(), req.lease)
	if err != nil {
		return fmt.Errorf("read escrow for lease %d: %w", req.lease, err)
	}
	if err := leaseAbandonDecision(state, req.lease, escrowFound && escrow.State == "Funded"); err != nil {
		if errors.Is(err, errDone) {
			fmt.Fprintf(stdout, "lease %d: %v\n", req.lease, err)
			fmt.Fprintln(stdout, databaseDeposit(ctx, client, req.databaseDir, req.wallet, req.chain, req.lease))
			return nil
		}
		return fmt.Errorf("refusing to abandon lease %d: %w", req.lease, err)
	}

	fmt.Fprintf(stdout, "abandon lease %d (provider %x, scheduled at block %d, finalized head %d)\n",
		req.lease, state.Provider, state.ScheduledAt, state.Head)
	fmt.Fprintln(stdout, "  the capacity reserved for it is released, and the deposit comes back to the tenant")
	fmt.Fprintln(stdout, "  the escrow of the lease is not returned by this call; claim it afterwards")
	if !req.yes {
		ok, err := confirmLeaseAbandon(stdin, stdout)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not confirmed: nothing was signed")
		}
	}
	version, err := client.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	if err := client.EnsureVersion(ctx); err != nil {
		return err
	}
	nonce, err := client.AccountNonce(ctx)
	if err != nil {
		return err
	}
	hash, err := client.SignAndSubmit(ctx, blockchainbridge.EncodeAbandonUnstartedCall(req.lease), nonce, version, genesis)
	if err != nil {
		return fmt.Errorf("submit abandon_unstarted_lease: %w", err)
	}
	fmt.Fprintf(stdout, "abandon_unstarted_lease submitted (%s); run the command again to see it released\n", hash)
	fmt.Fprintln(stdout, databaseDeposit(ctx, client, req.databaseDir, req.wallet, req.chain, req.lease))
	return nil
}

func confirmLeaseAbandon(stdin io.Reader, stdout io.Writer) (bool, error) {
	fmt.Fprint(stdout, "sign and submit this abandon_unstarted_lease call? [y/N] ")
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}
