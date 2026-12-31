package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
)

// `tenantctl database create` makes a managed database (ADR-058): it writes the tenant's keys into a new
// directory first, then submits the spec with those files. The keys are on disk before anything is sent, so
// a database is never created whose keys the tenant does not hold. If the submit fails, the keys are kept and
// the command prints how to retry with them.
const databaseUsage = `usage: tenantctl database create --dir <new-directory> --workload-id <uuid> [the same flags as tenantctl submit]
       tenantctl database connect --dir <database-directory> [--lease <n> --chain <json-rpc> --account <hex32>] [--address <private-ipv4>] [--show-password]
       tenantctl database remove-record --dir <database-directory> --wallet <seed-file> --chain <json-rpc> --lease-id <n> [--trust-rpc]
       tenantctl database record-held --dir <database-directory> --wallet <seed-file> --chain <json-rpc> [--trust-rpc]`

func runDatabase(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "connect" {
		return runConnect(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "remove-record" {
		return runDatabaseRemoveRecord(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "record-held" {
		return runDatabaseRecordHeld(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("a `database` subcommand is required (`create`, `connect`, `remove-record` or `record-held`)")
	}
	rest := args[1:]
	dir, rest, err := takeValue(rest, "--dir")
	if err != nil {
		return err
	}
	workload, _, err := takeValue(rest, "--workload-id")
	if err != nil {
		return err
	}
	if dir == "" || workload == "" {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("--dir and --workload-id are required: the keys are named for the workload")
	}
	if !tenantdbkeys.ValidWorkloadID(workload) {
		return fmt.Errorf("--workload-id must be a lower-case UUID")
	}
	material, err := tenantdbkeys.Generate(workload, time.Now())
	if err != nil {
		return err
	}
	groupID, err := tenantdbkeys.NewGroupID()
	if err != nil {
		return err
	}
	if err := tenantdbkeys.WriteAll(dir, material, groupID); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "database keys written to %s (the tenant password is in %s, mode 0600; it is never printed)\n",
		dir, tenantdbkeys.PasswordFile)

	// The notice is printed by submit, before anything is paid (DP127).
	submit := append(append([]string{"submit"}, rest...), "--workload-id", workload, "--database-dir", dir)
	if err := run(submit); err != nil {
		fmt.Fprintf(stderr, "the submit failed; the keys in %s are kept. Retry with the same keys: tenantctl %s\n",
			dir, strings.Join(submit, " "))
		return err
	}
	return nil
}

// takeValue removes `flag value` (or `flag=value`) from args and returns the value and the rest.
func takeValue(args []string, flag string) (string, []string, error) {
	var out []string
	value := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == flag:
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("%s needs a value", flag)
			}
			value = args[i+1]
			i++
		case strings.HasPrefix(a, flag+"="):
			value = strings.TrimPrefix(a, flag+"=")
		default:
			out = append(out, a)
		}
	}
	return value, out, nil
}

// databaseProviderNotice is what a customer reads before paying for a database. The provider may refuse
// it, and a refused lease stays pending. It names the way back, as the image-layer advice does.
func databaseProviderNotice() string {
	return "notice: a provider takes a managed database only when its database switch is on and every prerequisite is present, " +
		"so it may refuse this one. " + databaseSameProviderNotice() + " " +
		"A refused lease stays pending and does not start. " +
		"To get the deposit and the escrow back, run `tenantctl stop` from the block it names, or `tenantctl abandon` later."
}

// databaseSameProviderNotice is also read before paying for a container that connects to a database: the chain
// chooses that container's provider too, and from another provider it cannot reach the database.
func databaseSameProviderNotice() string {
	return "For now only a container on the database's own provider can reach it, and you cannot choose a container's provider yet (issue #1577): " +
		"with several providers, yours may land on another one, where it is billed and cannot connect."
}

// databaseLeaseProvider reads the database's provider before anything is paid for or ordered. A database whose
// lease cannot be read, is not on the chain, or has ended refuses the connecting container here, before its
// scheduling call.
func databaseLeaseProvider(ctx context.Context, client *tenantclient.Client, dir string) ([32]byte, error) {
	leaseID, _, err := readDatabaseLease(dir)
	if err != nil {
		return [32]byte{}, fmt.Errorf("the database's lease is not recorded in its directory, so nothing is ordered: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	lease, found, err := client.Lease(ctx, leaseID)
	if err != nil {
		return [32]byte{}, fmt.Errorf("the chain could not give the database's lease %d, so nothing is ordered: %w", leaseID, err)
	}
	if !found {
		return [32]byte{}, fmt.Errorf("the database's lease %d is not on the chain, so nothing is ordered", leaseID)
	}
	if lease.State == tenantclient.LeaseStateCompleted || lease.State == 3 || lease.State == 4 {
		return [32]byte{}, fmt.Errorf("the database's lease %d (state %d) has ended, so nothing is ordered", leaseID, lease.State)
	}
	return lease.Provider, nil
}

// connectNotice is the connecting container's notice, printed before payment once the database's provider is known.
func connectNotice(provider [32]byte) string {
	return databaseSameProviderNotice() + fmt.Sprintf(" The database runs on provider %x. A container the chain places on another "+
		"provider cannot reach it: tenantctl then stops before delivery and says not to fund the escrow. The scheduling "+
		"deposit comes back with `tenantctl stop`, from the end of the cancellation fee window; the transaction fees do not.", provider)
}

// containerElsewhere is the error when a connecting container lands on another provider than its database.
func containerElsewhere(database, container [32]byte) error {
	return fmt.Errorf("the container is on provider %x, but its database is on provider %x, so the two cannot reach each other: "+
		"nothing is delivered. Do not fund the escrow. Get the scheduling deposit back with `tenantctl stop`", container, database)
}
