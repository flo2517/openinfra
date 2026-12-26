package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
)

// checkDatabaseDirOfLease refuses, before anything is signed, a --database-dir that is not this lease's database. An
// empty dir passes.
func checkDatabaseDirOfLease(dir string, leaseID uint64) error {
	if dir == "" {
		return nil
	}
	if _, err := tenantdbkeys.ReadGroupID(dir); err != nil {
		return fmt.Errorf("--database-dir: %w. Nothing was signed", err)
	}
	stored, _, err := readDatabaseLease(dir)
	if err != nil {
		return fmt.Errorf("--database-dir: %w. Nothing was signed; the option can be left out", err)
	}
	if stored != leaseID {
		return fmt.Errorf("--database-dir: %s is the database of lease %d, not %d. Nothing was signed; the option can be left out", dir, stored, leaseID)
	}
	return nil
}

// databaseDeposit is the line about a managed database's deposit that `stop` and `abandon` print last. It never
// fails: at that point the lease's transaction is already sent. The chain does not say whether a lease ran a
// database, so without a directory the line is general.
func databaseDeposit(ctx context.Context, client *tenantclient.Client, dir, wallet, chain string, leaseID uint64) string {
	command := removeRecordCommand(dir, wallet, chain, leaseID)
	if dir == "" {
		return "database:     if this lease ran a managed database, its deposit (10 units) is still held. Once the lease is over, it comes back only with: " + command
	}
	held, err := databaseRecordHeld(ctx, client, dir)
	return databaseHoldNotice(held, err, command)
}

// databaseRecordHeld reports whether a database's epoch record still exists at the finalized head. The record is
// the customer's, so it is read under the customer's account.
func databaseRecordHeld(ctx context.Context, client *tenantclient.Client, dir string) (bool, error) {
	groupID, err := tenantdbkeys.ReadGroupID(dir)
	if err != nil {
		return false, err
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return false, err
	}
	resource := tenantdbkeys.DatabaseResourceID(genesis, groupID)
	_, held, err := tenantclient.ReadEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource)
	return held, err
}

// databaseHoldNotice says whether the deposit is still held. A failed read is said as such, never as "not held".
func databaseHoldNotice(held bool, err error, command string) string {
	switch {
	case err != nil:
		return fmt.Sprintf("database:     the chain could not say whether the database's deposit (10 units) is still held (%v). Once the lease is over, run: %s", err, command)
	case held:
		return "database:     its deposit (10 units) is still held. Once the lease is over, it comes back only with: " + command
	default:
		return "database:     no deposit is held for it"
	}
}

// removeRecordCommand is the command that returns the deposit, with the options that this chain endpoint needs.
func removeRecordCommand(dir, wallet, chain string, leaseID uint64) string {
	if dir == "" {
		dir = "<database-directory>"
	}
	command := fmt.Sprintf("tenantctl database remove-record --dir %s --wallet %s --chain %s --lease-id %d", dir, wallet, chain, leaseID)
	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return command
	}
	for _, endpoint := range endpoints {
		if loopback, err := isLoopbackEndpoint(endpoint); err != nil || !loopback {
			return command + " --trust-rpc"
		}
	}
	return command
}

// runDatabaseRecordHeld prints "record held: true" or "record held: false" at the finalized head, for the account the
// wallet acts for. Nothing is sent.
func runDatabaseRecordHeld(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl database record-held", flag.ContinueOnError)
	flags.SetOutput(stderr)
	genesisOpts := genesisFlags(flags)
	dir := flags.String("dir", "", "the database's directory")
	walletPath := flags.String("wallet", "", "the tenant's wallet seed file or keystore (the lease's consumer)")
	chain := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *dir == "" || *walletPath == "" || *chain == "" {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("--dir, --wallet and --chain are required")
	}
	endpoints, err := tenantclient.ParseEndpoints(*chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, stderr); err != nil {
		return err
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return fmt.Errorf("load wallet: %w", err)
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, stderr); err != nil {
		return err
	}
	// The record is the account's: after a key rotation, the wallet's key is not the account.
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	held, err := databaseRecordHeld(ctx, client, *dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "record held: %t\n", held)
	return nil
}
