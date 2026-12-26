package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
)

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

// databaseHoldNotice tells the customer that a database's deposit is still held, with the exact command that returns
// it. It is empty when no record is held, so stop and abandon print nothing for a plain lease.
func databaseHoldNotice(held bool, dir, wallet, chain string, leaseID uint64) string {
	if !held {
		return ""
	}
	return fmt.Sprintf("the database's deposit (10 units) is still held: its record is not removed. "+
		"It comes back only with: tenantctl database remove-record --dir %s --wallet %s --chain %s --lease-id %d",
		dir, wallet, chain, leaseID)
}

// runDatabaseRecordHeld is `tenantctl database record-held --dir D --wallet W --chain C`: a read-only check that prints
// "record held: true" or "record held: false" at the finalized head. Nothing is sent.
func runDatabaseRecordHeld(args []string, stdout, stderr io.Writer) error {
	dir, rest, err := takeValue(args, "--dir")
	if err != nil {
		return err
	}
	walletPath, rest, err := takeValue(rest, "--wallet")
	if err != nil {
		return err
	}
	chain, _, err := takeValue(rest, "--chain")
	if err != nil {
		return err
	}
	if dir == "" || walletPath == "" || chain == "" {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("--dir, --wallet and --chain are required")
	}
	seed, err := loadWalletSeed(walletPath)
	if err != nil {
		return fmt.Errorf("load wallet: %w", err)
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewClient(chain, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, walletPath, genesisOptions{}, stderr); err != nil {
		return err
	}
	held, err := databaseRecordHeld(ctx, client, dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "record held: %t\n", held)
	return nil
}
