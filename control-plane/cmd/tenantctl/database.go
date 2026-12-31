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

// errOtherProvider says that the chain placed a connecting container away from its database.
var errOtherProvider = errors.New("a container there cannot reach the database")

// finalizedLeases reads a lease at the finalized head.
type finalizedLeases interface {
	Lease(ctx context.Context, leaseID uint64) (tenantclient.FinalizedLease, bool, error)
}

// databaseLeaseProvider is the provider that runs the database of a directory, read from the database's own lease.
// A connecting container is only ordered when it is known, so every error here comes before anything is paid.
func databaseLeaseProvider(ctx context.Context, chain finalizedLeases, dir string) ([32]byte, error) {
	leaseID, specHash, err := readDatabaseLease(dir)
	if err != nil {
		return [32]byte{}, err
	}
	if leaseID == 0 {
		return [32]byte{}, errors.New("the database of this directory is not placed yet: order it first")
	}
	lease, found, err := chain.Lease(ctx, leaseID)
	if err != nil {
		return [32]byte{}, fmt.Errorf("read the database's lease %d: %w", leaseID, err)
	}
	if !found || lease.ResourceHash != specHash {
		return [32]byte{}, fmt.Errorf("the database's lease %d is not on this chain", leaseID)
	}
	if lease.State != tenantclient.LeaseStateCreated && lease.State != tenantclient.LeaseStateActive {
		return [32]byte{}, fmt.Errorf("the database's lease %d is no longer running (state %d)", leaseID, lease.State)
	}
	return lease.Provider, nil
}

// connectProviderNotice is the connecting container's notice, read before it is paid for. It names the database's
// provider. The chain chooses the container's own provider, so it may be another one.
func connectProviderNotice(provider [32]byte) string {
	return fmt.Sprintf("the database runs on provider %x, and for now only a container on that provider can reach it. "+
		"The chain chooses this container's provider when the order is placed (issue #1577). If it chooses another one, this command "+
		"delivers nothing and says how to get the deposit back; the transaction fees are not returned. "+
		"Fund the escrow only after this command has succeeded.", provider)
}

// sameProviderCheck refuses a provider other than the database's, before the spec is delivered. first is another
// check of the same provider, or nil.
func sameProviderCheck(database [32]byte, first func(context.Context, [32]byte) error) func(context.Context, [32]byte) error {
	return func(ctx context.Context, chosen [32]byte) error {
		if chosen != database {
			return fmt.Errorf("the database runs on provider %x: %w", database, errOtherProvider)
		}
		if first != nil {
			return first(ctx, chosen)
		}
		return nil
	}
}

// otherProviderAdvice is what follows a container that landed away from its database.
func otherProviderAdvice(leaseID uint64) string {
	return refusedLeaseMoney(leaseID) +
		" To try again, place a new order without --workload-id: the chain may choose the same provider again."
}
