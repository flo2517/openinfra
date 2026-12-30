package tenantobjects

// The lease a read grant is for (ADR-068 Amendment 1): who the reader is and
// how long a grant may last.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// leaseRecordBytes is the size of one pallet-lease::Leases value: provider 32,
// consumer 32, resource hash 32, start 4, end 4, state 1.
const leaseRecordBytes = 105

// States of pallet-lease::LeaseState under which a reader has something to
// run: a lease is Created until its workload is confirmed, then Active.
const (
	leaseCreated = 0
	leaseActive  = 1
)

// leaseMarginBlocks is taken off what is left of a lease, for the time between
// reading it and the grant being used.
const leaseMarginBlocks = 20

// ErrNoLiveLease says that there is no lease a grant could be made for.
var ErrNoLiveLease = errors.New("tenantobjects: no live lease")

// Lease is what bounds a grant.
type Lease struct {
	// Reader is the registered key of the lease's provider: its Agent's
	// identity key, which the grant names.
	Reader [32]byte
	// Provider and Consumer are the accounts the lease binds. The consumer is
	// who the lease belongs to.
	Provider, Consumer [32]byte
	// Remaining is what is left of the lease at the chain's block time, short
	// of a margin. A slower chain makes the real lease longer, never shorter.
	Remaining time.Duration
	// End is the lease's recorded end, in blocks (the grant's expiry is counted from it).
	End uint64
}

// Lease reads the lease and its provider at one finalized head. What is left of
// it is counted from the best block, so that late finality does not lengthen it.
func (r Registry) Lease(ctx context.Context, id uint64) (Lease, error) {
	head, err := r.RPC.FinalizedHead(ctx)
	if err != nil {
		return Lease{}, fmt.Errorf("read the finalized head: %w", err)
	}
	return r.LeaseAt(ctx, id, head)
}

// LeaseAt reads the lease at the finalized head the caller pinned, so that a key read at the same head describes the
// same block.
func (r Registry) LeaseAt(ctx context.Context, id uint64, head string) (Lease, error) {
	var lease Lease
	header, err := r.RPC.HeaderAt(ctx, head)
	if err != nil {
		return lease, fmt.Errorf("read the finalized header: %w", err)
	}
	now, err := header.BlockNumber()
	if err != nil {
		return lease, fmt.Errorf("read the finalized header: %w", err)
	}
	best, err := r.RPC.LatestHeader(ctx)
	if err != nil {
		return lease, fmt.Errorf("read the best header: %w", err)
	}
	newest, err := best.BlockNumber()
	if err != nil {
		return lease, fmt.Errorf("read the best header: %w", err)
	}
	now = max(now, newest)
	record, found, err := r.RPC.Storage(ctx, blockchainbridge.LeaseStorageKey(id), head)
	if err != nil {
		return lease, fmt.Errorf("read lease %d: %w", id, err)
	}
	if !found {
		return lease, fmt.Errorf("%w: lease %d is not on the chain", ErrNoLiveLease, id)
	}
	if len(record) != leaseRecordBytes {
		return lease, fmt.Errorf("lease %d is %d bytes, expected %d", id, len(record), leaseRecordBytes)
	}
	if state := record[104]; state != leaseCreated && state != leaseActive {
		return lease, fmt.Errorf("%w: lease %d is over or disputed", ErrNoLiveLease, id)
	}
	end := uint64(binary.LittleEndian.Uint32(record[100:104]))
	if end <= now+leaseMarginBlocks {
		return lease, fmt.Errorf("%w: lease %d has ended or is about to", ErrNoLiveLease, id)
	}
	lease.End = end
	lease.Remaining = time.Duration(end-now-leaseMarginBlocks) * time.Duration(blockchainbridge.BlockSeconds) * time.Second //nolint:gosec // end is a u32
	copy(lease.Provider[:], record[:32])
	copy(lease.Consumer[:], record[32:64])
	if lease.Reader, err = r.keyAt(ctx, lease.Provider, head); err != nil {
		return lease, fmt.Errorf("the provider of lease %d: %w", id, err)
	}
	return lease, nil
}
