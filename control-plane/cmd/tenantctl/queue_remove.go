package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
)

type queueFunds interface {
	QueueDeposit(ctx context.Context) (uint64, error)
	FreeBalance(ctx context.Context) (uint64, error)
}

// showQueueDeposit says, before anything is signed, what the chain will hold for a new queue, and refuses an account
// that cannot pay it.
func showQueueDeposit(ctx context.Context, client queueFunds, out io.Writer) error {
	deposit, err := client.QueueDeposit(ctx)
	if err != nil {
		return err
	}
	free, err := client.FreeBalance(ctx)
	if err != nil {
		return fmt.Errorf("read the free balance: %w", err)
	}
	if free <= deposit {
		return fmt.Errorf("the chain holds %d units for a queue and the account has %d free: nothing was signed", deposit, free)
	}
	fmt.Fprintf(out, "deposit: %d units are held for this queue, and come back with `tenantctl queue retire` then `tenantctl queue remove`\n", deposit)
	return nil
}

// runQueueEnd implements the two last steps of a queue. `queue retire` ends it for good: the replicas refuse every
// request for it. `queue remove` then deletes its record on chain, and the deposit comes back (ADR-073 Amendment 4).
func runQueueEnd(command string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue "+command, flag.ContinueOnError)
	genesisOpts := genesisFlags(fs)
	walletPath := fs.String("wallet", "", "the wallet of the queue's owner")
	chainRPC := fs.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := fs.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning on every run)")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id, as printed by queue create")
	waitSecs := fs.Int("wait-secs", 120, "how long to wait for the finalized chain to show the change")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *chainRPC == "" || *queueIDHex == "" {
		return fmt.Errorf("usage: tenantctl queue %s --wallet <file> --chain <json-rpc> --queue-id-hex <hex>", command)
	}
	queueID, err := hex.DecodeString(*queueIDHex)
	if err != nil || len(queueID) == 0 {
		return errors.New("--queue-id-hex must be hex")
	}
	endpoints, err := tenantclient.ParseEndpoints(*chainRPC)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	reader, err := chainReader(*chainRPC, *trustRPC)
	if err != nil {
		return err
	}
	seed, err := loadWalletSeed(*walletPath)
	if err != nil {
		return err
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := resolveSigningGenesis(ctx, client, *walletPath, *genesisOpts, os.Stderr); err != nil {
		return err
	}
	// Both calls are for the chain only, so after a key change the key in force makes them for the queue's account.
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	owner := client.Account()
	idHash := tenantclient.QueueIDHash(owner, queueID)
	record, err := reader.Queue(owner, idHash)
	if err != nil {
		return fmt.Errorf("read the queue on chain: %w", err)
	}
	if err := queueCanEnd(command, record); err != nil {
		return err
	}

	var submitted string
	done := func(now queueregistry.Record) bool { return now.Retired || !now.Found }
	result := "retired: `tenantctl queue remove` now gives its deposit back"
	if command == "retire" {
		submitted, err = client.RetireQueue(ctx, idHash)
	} else {
		held, heldErr := client.QueueDepositHeld(ctx, idHash)
		if heldErr != nil {
			return heldErr
		}
		fmt.Fprintf(out, "%d units held for this queue come back to 0x%x\n", held, owner)
		done = func(now queueregistry.Record) bool { return !now.Found }
		result = "removed"
		submitted, err = client.RemoveQueue(ctx, idHash)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "submitted %s: %s\n", command, submitted)
	deadline := time.Now().Add(time.Duration(*waitSecs) * time.Second)
	for {
		now, err := reader.Queue(owner, idHash)
		if err == nil && done(now) {
			fmt.Fprintln(out, result)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the finalized chain does not show it after %ds (submitted %s, last read error: %v): read it again with `tenantctl queue version`", *waitSecs, submitted, err)
		}
		time.Sleep(2 * time.Second)
	}
}

// queueCanEnd refuses, before anything is signed, what the chain would refuse.
func queueCanEnd(command string, record queueregistry.Record) error {
	switch {
	case !record.Found:
		return errors.New("no queue is registered on chain for this owner and queue id")
	case command == "retire" && record.Retired:
		return errors.New("the queue is already retired")
	case command == "remove" && !record.Retired:
		return errors.New("the queue is still active: run `tenantctl queue retire` first. That ends it for good, so read what is left in it before")
	}
	return nil
}
