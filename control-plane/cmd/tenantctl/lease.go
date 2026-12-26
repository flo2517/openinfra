package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl status` and `tenantctl stop` (ADR-062 §2, Stage A). Both talk
// only to the chain endpoint the tenant names (behind the same trust gate
// as submit) and never to a Control Plane: status reads the finalized
// Leases entry, stop signs request_completion with the tenant's own key
// (ADR-045 §5, K5).

// leaseStateName maps pallet-lease's LeaseState discriminant to its name.
var leaseStateName = map[byte]string{
	0: "Created",
	1: "Active",
	2: "Completed", // tenantclient.LeaseStateCompleted
	3: "Expired",
	4: "Disputed",
}

func runStatus(args []string) error {
	flags := flag.NewFlagSet("tenantctl status", flag.ContinueOnError)
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	leaseID := flags.Uint64("lease-id", 0, "the lease id to read at the finalized head")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl status --chain <json-rpc> --lease-id <n> [--trust-rpc]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *chainRPC == "" || *leaseID == 0 {
		return errors.New("missing required flags: --chain and --lease-id")
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	// status needs no wallet: it reads public chain state only, and the
	// client it builds never signs. NewClient still wants a 32-byte seed, so
	// a zero seed stands in; it is never used to sign or to look up an account.
	readOnlySeed := make([]byte, tenantkeystore.SeedLen)
	client, err := tenantclient.NewFailoverClient(endpoints, readOnlySeed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lease, found, err := client.Lease(ctx, *leaseID)
	if err != nil {
		return fmt.Errorf("read lease %d at the finalized head: %w", *leaseID, err)
	}
	if !found {
		return fmt.Errorf("lease %d does not exist on the finalized head", *leaseID)
	}
	name, ok := leaseStateName[lease.State]
	if !ok {
		name = "unknown(" + strconv.Itoa(int(lease.State)) + ")"
	}
	fmt.Printf("lease:        %d\n", *leaseID)
	fmt.Printf("state:        %s\n", name)
	fmt.Printf("provider:     %x\n", lease.Provider)
	fmt.Printf("start_block:  %d\n", lease.Start)
	fmt.Printf("end_block:    %d\n", lease.End)
	fmt.Println(volumeRetentionNotice)
	if lease.State == 0 {
		// A lease that has not started: say what it means and the free way out, from the chain.
		if state, err := blockchainbridge.ReadUnstartedLease(ctx, client.RPC(), *leaseID); err == nil {
			printNotStartedAdvice(state, *leaseID, *chainRPC)
		}
	}
	return nil
}

// volumeRetentionNotice is said where a customer stops a lease or sees when it ends (ADR-034
// Amendment 1). The chain does not say whether a lease mounted a volume, so it is always said.
const volumeRetentionNotice = "volumes:      copy your data out of a volume (--volume) before you stop the lease or it ends. You cannot choose a new lease's provider to get back to it, and it is erased 7 days after your last lease that mounted it is over"

func runStop(args []string) error {
	flags := flag.NewFlagSet("tenantctl stop", flag.ContinueOnError)
	genesisOpts := genesisFlags(flags)
	walletPath := flags.String("wallet", "", "the tenant's wallet seed file or keystore (the lease's consumer -- the signer)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	leaseID := flags.Uint64("lease-id", 0, "the lease to stop")
	databaseDir := flags.String("database-dir", "", "the database directory of the lease, if it is a managed database: its deposit is reported")
	waitSecs := flags.Int("wait-secs", 120, "how long to wait for the finalized chain to show the stop")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl stop --wallet <seed-file> --chain <json-rpc> --lease-id <n> [--database-dir <database-directory>] [--trust-rpc]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *chainRPC == "" || *leaseID == 0 {
		return errors.New("missing required flags: --wallet, --chain and --lease-id")
	}
	if err := checkDatabaseDirOfLease(*databaseDir, *leaseID); err != nil {
		return err
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, os.Stderr); err != nil {
		return err
	}
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
		return err
	}
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	// Said before anything is signed: Stop first waits for the lease to
	// start, so there is time to interrupt.
	if lease, found, err := client.Lease(ctx, *leaseID); err == nil && found && lease.State == tenantclient.LeaseStateCreated {
		fmt.Fprintf(os.Stderr, "lease %d has not started. If it still has not after a short wait, this cancels it: within %d blocks of scheduling, cancelling burns %d units of the scheduling deposit.\n",
			*leaseID, tenantclient.CancelFeeWindowBlocks, tenantclient.CancelFeeUnits)
	}
	// Before the stop: afterwards the customer may not reach the data. It asks nothing, so scripts run as before.
	fmt.Fprintln(os.Stderr, volumeRetentionNotice)
	outcome, err := client.Stop(ctx, *leaseID, time.Duration(*waitSecs)*time.Second)
	if err != nil {
		return err
	}
	// Said last and never as a failure: the lease is already stopped.
	defer func() {
		fmt.Println(databaseDeposit(ctx, client, *databaseDir, *walletPath, *chainRPC, *leaseID))
	}()
	if outcome == tenantclient.StopCancelled {
		fmt.Printf("lease %d: cancelled before it started (finalized). Within %d blocks of scheduling, the base scheduling deposit is burned; later the whole deposit is returned.\n", *leaseID, tenantclient.CancelFeeWindowBlocks)
		return nil
	}
	fmt.Printf("lease %d: Completed on the finalized head\n", *leaseID)
	return nil
}
