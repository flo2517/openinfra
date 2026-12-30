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
	"path/filepath"
	"strconv"
	"time"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
)

// removedMarkFile is written in a database directory before `remove-record` sends its removal (ADR-076
// Amendment 1). A removed resource id is never used again, so a directory with the
// mark refuses every new submit.
const removedMarkFile = "record-removed"

// recordWaitTimeout bounds the wait for a database's epoch record to finalize.
const recordWaitTimeout = 120 * time.Second

// databaseRecordNotice is printed before anything is paid: a database needs a second signed transaction, and
// its 10 units of deposit come back only through `remove-record` after the lease is over.
func databaseRecordNotice() string {
	return "a managed database needs a second signed transaction (its fee) and holds 10 units of deposit (ADR-076 Amendment 1). " +
		"The deposit comes back only with: tenantctl database remove-record --dir <database-directory> after the lease is over."
}

// refuseRemovedDirectory refuses a database directory whose record was removed: its resource id is used up.
func refuseRemovedDirectory(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, removedMarkFile)); err == nil {
		return fmt.Errorf("the record of this database was removed (%s is in %s): its resource id is used up, so a new database needs a new directory with a new group id", removedMarkFile, dir)
	}
	return nil
}

// databaseEpochStep is the submit's before-delivery step of a managed database: the
// lease is this wallet's, is Created or Active, and its writer is the lease's provider. Then the record is made
// final, and only then is the spec delivered.
func databaseEpochStep(client *tenantclient.Client, dir string, groupID, serverKey [32]byte, stdout io.Writer) func(context.Context, uint64, tenantclient.FinalizedLease) error {
	return func(ctx context.Context, leaseID uint64, lease tenantclient.FinalizedLease) error {
		if lease.State != tenantclient.LeaseStateCreated && lease.State != tenantclient.LeaseStateActive {
			return fmt.Errorf("lease %d is in state %d: a database record is only made for a lease that is Created or Active", leaseID, lease.State)
		}
		if reason, found, err := client.LeaseEndReason(ctx, leaseID); err != nil {
			return err
		} else if found && tenantclient.CancelledUnstarted(reason) {
			return fmt.Errorf("lease %d was cancelled before it started: no database is made and nothing runs. Order a new lease", leaseID)
		}
		genesis, err := client.GenesisHash(ctx)
		if err != nil {
			return err
		}
		resource := tenantdbkeys.DatabaseResourceID(genesis, groupID)
		groupHash := tenantclient.DatabaseGroupHash(genesis, groupID, serverKey, lease.Provider)
		fmt.Fprintf(stdout, "lease %d is reserved. Waiting up to %d s for the database's epoch record to be final. Nothing is running and no usage is billed while waiting.\n",
			leaseID, int(recordWaitTimeout/time.Second))
		err = tenantclient.EnsureEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource, lease.Provider, groupHash,
			recordWaitTimeout, 2*time.Second)
		switch {
		case err == nil:
			fmt.Fprintf(stdout, "the epoch record is final: writer %x. Its deposit is held until, once the lease is over, you run: tenantctl database remove-record --dir %s --lease-id %d --wallet <seed-file> --chain <json-rpc>\n", lease.Provider, dir, leaseID)
			return nil
		case errors.Is(err, tenantclient.ErrEpochRecordPending):
			return fmt.Errorf("%w. lease %d is reserved, nothing is running and no usage is billed. Run the same command again, or `tenantctl stop --lease-id %d`. A stop within 200 blocks of the reservation burns the 10-unit base deposit; the term keeps running",
				err, leaseID, leaseID)
		default:
			return err
		}
	}
}

// runDatabaseRemoveRecord is `tenantctl database remove-record --dir D --wallet W --chain C --lease-id N`. It removes the
// record of a database whose lease is over, returning its deposit. Refused while the lease is Created, Active or
// Disputed (an Agent that finds no record stops the running database). The mark is written before the removal.
func runDatabaseRemoveRecord(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl database remove-record", flag.ContinueOnError)
	flags.SetOutput(stderr)
	genesisOpts := genesisFlags(flags)
	dirFlag := flags.String("dir", "", "the database's directory")
	walletFlag := flags.String("wallet", "", "the tenant's wallet seed file or keystore (the lease's consumer)")
	chain := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	leaseFlag := flags.Uint64("lease-id", 0, "the database's lease, which must be over")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (ADR-062 §4 Stage A; prints a warning on every run)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	dir, walletPath, leaseID := *dirFlag, *walletFlag, *leaseFlag
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if dir == "" || walletPath == "" || *chain == "" || leaseID == 0 {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("--dir, --wallet, --chain and --lease-id are required")
	}
	endpoints, err := tenantclient.ParseEndpoints(*chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if err := checkChainTrust(endpoints, *trustRPC, stderr); err != nil {
		return err
	}
	groupID, err := tenantdbkeys.ReadGroupID(dir)
	if err != nil {
		return err
	}
	seed, err := loadWalletSeed(walletPath)
	if err != nil {
		return fmt.Errorf("load wallet: %w", err)
	}
	defer zeroBytes(seed)
	client, err := tenantclient.NewFailoverClient(endpoints, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	genesis, err := resolveSigningGenesis(ctx, client, walletPath, *genesisOpts, stderr)
	if err != nil {
		return err
	}
	if err := client.ActForItsAccount(ctx); err != nil {
		return err
	}
	// The storage layouts and call numbers below hold for one runtime only.
	if err := client.EnsureVersion(ctx); err != nil {
		return err
	}
	lease, found, err := client.Lease(ctx, leaseID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("lease %d does not exist at the finalized head", leaseID)
	}
	if lease.Consumer != client.Account() {
		return fmt.Errorf("lease %d belongs to another account: nothing is removed", leaseID)
	}
	reason, reasonFound, err := client.LeaseEndReason(ctx, leaseID)
	if err != nil {
		return err
	}
	if err := recordRemovable(leaseID, lease.State, reason, reasonFound); err != nil {
		return err
	}
	// The directory's lease file names the lease its record was made for, and the spec it was ordered with.
	// A different lease or spec is refused: nothing is removed for it.
	storedLease, storedSpec, err := readDatabaseLease(dir)
	if err != nil {
		return err
	}
	if storedLease != leaseID {
		return fmt.Errorf("the lease file of this directory names lease %d, not %d: nothing is removed", storedLease, leaseID)
	}
	if lease.ResourceHash != storedSpec {
		return fmt.Errorf("lease %d was not ordered with this directory's spec: nothing is removed", leaseID)
	}
	resource := tenantdbkeys.DatabaseResourceID(genesis, groupID)
	// The mark comes first: a crash after the removal must never let the directory be used again.
	if err := os.WriteFile(filepath.Join(dir, removedMarkFile), []byte("record of lease "+strconv.FormatUint(leaseID, 10)+" removed\n"), 0o600); err != nil {
		return fmt.Errorf("write the removal mark: %w", err)
	}
	_, held, err := tenantclient.ReadEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource)
	if err != nil {
		return err
	}
	if !held {
		fmt.Fprintf(stdout, "this database has no record on the finalized chain: nothing is held for it, and nothing was sent.\n")
		return nil
	}
	if err := tenantclient.RemoveEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource,
		recordWaitTimeout, 2*time.Second); err != nil {
		return fmt.Errorf("%w (the mark is kept; running the same command again sends the removal again)", err)
	}
	fmt.Fprintf(stdout, "the record of this database is removed; its deposit (10 units) is returned to %x.\n", client.Account())
	return nil
}

// databaseLeaseFile names the spec hash a database was ordered with and its lease, so a later `remove-record` can
// check that it removes the right record. The lease is 0 from the order until the chain has placed it.
const databaseLeaseFile = "lease"

// claimDatabaseDirectory ties a database directory to one order, before anything is paid. A directory holds one group
// id, so one record: a second order from it could never start, and its lease would let `remove-record` remove the
// record of the first database while that one runs.
func claimDatabaseDirectory(dir string, specHash [32]byte) error {
	path := filepath.Join(dir, databaseLeaseFile)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if _, err := fmt.Fprintf(file, databaseLeaseFormat, 0, specHash); err != nil {
			_ = file.Close()
			return fmt.Errorf("write %s: %w", path, err)
		}
		return file.Close()
	}
	if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("write %s: %w", path, err)
	}
	lease, stored, err := readDatabaseLease(dir)
	if err != nil {
		return err
	}
	if stored != specHash {
		return fmt.Errorf("%s was already used for another order (lease %d): one directory is one database. Nothing is paid. Make a new directory with `tenantctl database create`, or repeat the first order with the same flags and --workload-id", dir, lease)
	}
	return nil
}

const databaseLeaseFormat = "lease=%d\nspec=%x\n"

// writeDatabaseLease records the lease id and spec hash of a database order in its directory.
func writeDatabaseLease(dir string, leaseID uint64, specHash [32]byte) error {
	body := fmt.Sprintf(databaseLeaseFormat, leaseID, specHash)
	return os.WriteFile(filepath.Join(dir, databaseLeaseFile), []byte(body), 0o600)
}

// readDatabaseLease reads what writeDatabaseLease wrote.
func readDatabaseLease(dir string) (uint64, [32]byte, error) {
	var spec [32]byte
	data, err := os.ReadFile(filepath.Join(dir, databaseLeaseFile))
	if err != nil {
		return 0, spec, fmt.Errorf("the lease file of this directory is not readable: %w", err)
	}
	var leaseID uint64
	var specHex string
	if _, err := fmt.Sscanf(string(data), "lease=%d\nspec=%s", &leaseID, &specHex); err != nil {
		return 0, spec, fmt.Errorf("the lease file of this directory is malformed: %w", err)
	}
	raw, err := hex.DecodeString(specHex)
	if err != nil || len(raw) != 32 {
		return 0, spec, errors.New("the lease file of this directory holds no valid spec hash")
	}
	copy(spec[:], raw)
	return leaseID, spec, nil
}

// databaseBalanceCheck refuses to pay for a database order the customer cannot cover: the fees at signing, the
// scheduling deposit and the record's. Nothing is sent when it refuses. An order that the chain has already
// placed is not checked: its reservation is paid, and a rerun must be able to finish it.
func databaseBalanceCheck(ctx context.Context, client *tenantclient.Client, specHash [32]byte, locators int, stdout io.Writer) error {
	if _, _, placed, err := client.ScheduledWorkload(ctx, specHash); err != nil {
		return err
	} else if placed {
		return nil
	}
	free, err := client.FreeBalance(ctx)
	if err != nil {
		return err
	}
	need := tenantclient.RequiredDatabaseBalance(locators)
	if free < need {
		return fmt.Errorf("the free balance is %d units, and this database needs %d at signing (the highest fees the chain can ask, most of which it gives back, and two deposits): nothing is paid", free, need)
	}
	fmt.Fprintf(stdout, "free balance %d units covers the %d units this order needs at signing (the lease's escrow comes on top).\n", free, need)
	return nil
}

// recordRemovable decides whether a lease is over, so that its database's record may be removed. Completed and
// Expired say it by themselves (a lease that ended before runtime 45 has no recorded reason). A lease that was
// cancelled or abandoned before it started still reads Created: only its recorded reason proves that it is over.
// Everything else refuses, because an Agent that finds no record stops the running database.
func recordRemovable(leaseID uint64, state, reason byte, reasonFound bool) error {
	switch state {
	case tenantclient.LeaseStateCompleted, tenantclient.LeaseStateExpired:
		return nil
	case tenantclient.LeaseStateCreated:
		if reasonFound && tenantclient.CancelledUnstarted(reason) {
			return nil
		}
	}
	return fmt.Errorf("lease %d is not over (state %d at the finalized head): nothing is removed. Without its record a running database is stopped. End the lease first with `tenantctl stop --lease-id %d`", leaseID, state, leaseID)
}
