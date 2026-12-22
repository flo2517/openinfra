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

// leaseMarginBlocks is taken off what is left of a lease: the finalized head
// trails the chain by a few blocks.
const leaseMarginBlocks = 20

// ErrNoLiveLease says that there is no lease a grant could be made for.
var ErrNoLiveLease = errors.New("tenantobjects: no live lease")

// Lease is what bounds a grant.
type Lease struct {
	// Reader is the registered key of the lease's provider: its Agent's
	// identity key, which the grant names.
	Reader [32]byte
	// Remaining is what is left of the lease at the chain's block time, short
	// of a margin. A slower chain makes the real lease longer, never shorter.
	Remaining time.Duration
}

// Lease reads the lease and its provider at one finalized head.
func (r Registry) Lease(ctx context.Context, id uint64) (Lease, error) {
	var lease Lease
	head, err := r.RPC.FinalizedHead(ctx)
	if err != nil {
		return lease, fmt.Errorf("read the finalized head: %w", err)
	}
	header, err := r.RPC.HeaderAt(ctx, head)
	if err != nil {
		return lease, fmt.Errorf("read the finalized header: %w", err)
	}
	now, err := header.BlockNumber()
	if err != nil {
		return lease, fmt.Errorf("read the finalized header: %w", err)
	}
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
	lease.Remaining = time.Duration(end-now-leaseMarginBlocks) * time.Duration(blockchainbridge.BlockSeconds) * time.Second //nolint:gosec // end is a u32
	var provider [32]byte
	copy(provider[:], record[:32])
	if lease.Reader, err = r.keyAt(ctx, provider, head); err != nil {
		return lease, fmt.Errorf("the provider of lease %d: %w", id, err)
	}
	return lease, nil
}
