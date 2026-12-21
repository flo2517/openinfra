package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/tenantclient"
)

// runStop is `tenantctl stop`: the tenant's own signed request_completion
// (ADR-045 §5, ADR-043 K5). It needs no Control Plane: the Agent sees the
// Completed lease on chain and stops the container.
func runStop(args []string) error {
	flags := flag.NewFlagSet("tenantctl stop", flag.ExitOnError)
	walletPath := flags.String("wallet", "", "the tenant's 32-byte Ed25519 seed file (the lease's consumer -- the signer)")
	chainRPC := flags.String("chain", "", "the chain's JSON-RPC endpoint")
	leaseID := flags.Uint64("lease-id", 0, "the lease to stop (the signer must be its consumer)")
	waitSecs := flags.Int("wait-secs", 120, "how long to wait for the finalized lease to read Completed")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: tenantctl stop --wallet <seed-file> --chain <json-rpc> --lease-id <n> [--wait-secs <n>]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	var missing []string
	if *walletPath == "" {
		missing = append(missing, "--wallet")
	}
	if *chainRPC == "" {
		missing = append(missing, "--chain")
	}
	if *leaseID == 0 {
		missing = append(missing, "--lease-id")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required flags: %s", strings.Join(missing, ", "))
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)

	client, err := tenantclient.NewClient(*chainRPC, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := client.RequestCompletion(ctx, *leaseID, time.Duration(*waitSecs)*time.Second); err != nil {
		return errors.Join(errors.New("tenantctl stop failed"), err)
	}
	fmt.Printf("lease: %d\nstate: Completed (finalized)\n", *leaseID)
	return nil
}
