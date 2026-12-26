package main

import (
	"context"
	"encoding/hex"
	"errors"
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
func databaseEpochStep(client *tenantclient.Client, groupID, serverKey [32]byte, stdout io.Writer) func(context.Context, uint64, tenantclient.FinalizedLease) error {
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
			fmt.Fprintf(stdout, "the epoch record is final: writer %x, deposit held.\n", lease.Provider)
			return nil
		case errors.Is(err, tenantclient.ErrEpochRecordPending):
			return fmt.Errorf("%w. lease %d is reserved, nothing is running and no usage is billed. Run the same command again, or `tenantctl stop --lease-id %d`. A stop within 200 blocks of the reservation burns the 10-unit base deposit; the term keeps running. (%v)",
				err, leaseID, leaseID, err)
		default:
			return err
		}
	}
}

// runDatabaseRemoveRecord is `tenantctl database remove-record --dir D --wallet W --chain C --lease-id N`. It removes the
// record of a database whose lease is over, returning its deposit. Refused while the lease is Created, Active or
// Disputed (an Agent that finds no record stops the running database). The mark is written before the removal.
func runDatabaseRemoveRecord(args []string, stdout, stderr io.Writer) error {
	dir, rest, err := takeValue(args, "--dir")
	if err != nil {
		return err
	}
	walletPath, rest, err := takeValue(rest, "--wallet")
	if err != nil {
		return err
	}
	chain, rest, err := takeValue(rest, "--chain")
	if err != nil {
		return err
	}
	leaseRaw, _, err := takeValue(rest, "--lease-id")
	if err != nil {
		return err
	}
	if dir == "" || walletPath == "" || chain == "" || leaseRaw == "" {
		fmt.Fprintln(stderr, databaseUsage)
		return errors.New("--dir, --wallet, --chain and --lease-id are required")
	}
	leaseID, err := strconv.ParseUint(leaseRaw, 10, 64)
	if err != nil {
		return fmt.Errorf("--lease-id: %w", err)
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
	client, err := tenantclient.NewClient(chain, seed, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	genesis, err := resolveSigningGenesis(ctx, client, walletPath, genesisOptions{}, stderr)
	if err != nil {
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
	if err := removalEndCheck(leaseID, reason, reasonFound); err != nil {
		return err
	}
	switch lease.State {
	case tenantclient.LeaseStateCompleted, 3: // ended: completed or expired
	default:
		return fmt.Errorf("lease %d is in state %d: its record is removed only once the lease is over (Created, Active and Disputed refuse)", leaseID, lease.State)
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
	if err := tenantclient.RemoveEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource,
		recordWaitTimeout, 2*time.Second); err != nil {
		return fmt.Errorf("%w (the mark is kept; running the same command again sends the removal again)", err)
	}
	fmt.Fprintf(stdout, "the record of this database is removed; its deposit (10 units) is returned to %x.\n", client.Account())
	return nil
}

// databaseLeaseFile names the lease a database's record was made for and the spec hash it was ordered with. It is
// written right after the order, so a later `remove-record` can check that it removes the right record.
const databaseLeaseFile = "lease"

// writeDatabaseLease records the lease id and spec hash of a database order in its directory.
func writeDatabaseLease(dir string, leaseID uint64, specHash [32]byte) error {
	body := fmt.Sprintf("lease=%d\nspec=%x\n", leaseID, specHash)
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

// databaseBalanceCheck refuses to pay for a database order the customer cannot cover: the scheduling reservation,
// the record's deposit and the fee allowance. Nothing is sent when it refuses.
func databaseBalanceCheck(ctx context.Context, client *tenantclient.Client, specBytes int, stdout io.Writer) error {
	free, err := client.FreeBalance(ctx)
	if err != nil {
		return err
	}
	need := tenantclient.RequiredDatabaseBalance(specBytes)
	if free < need {
		return fmt.Errorf("the free balance is %d units, and this database needs %d (reservation, record deposit and fee allowance): nothing is paid", free, need)
	}
	fmt.Fprintf(stdout, "free balance %d units covers the %d units this database needs.\n", free, need)
	return nil
}

// removalEndCheck decides from the lease's recorded end reason whether its record may be removed. It fails closed:
// without a recorded reason the end is not proven, so nothing is removed.
func removalEndCheck(leaseID uint64, reason byte, found bool) error {
	if !found {
		return fmt.Errorf("lease %d has no recorded end reason at the finalized head: nothing is removed (the lease may still be open, or the chain records no reason)", leaseID)
	}
	if tenantclient.CancelledUnstarted(reason) {
		return fmt.Errorf("lease %d was cancelled before it started: its record is removed with this command only after the database's record was made, and no usage was billed", leaseID)
	}
	return nil
}
