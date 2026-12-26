package tenantclient

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// LeaseEnds[lease_id] records why a lease ended (ADR-045 Amendment 10): the reason's index, then the block.
// The indices are the runtime's EndReason discriminants.
const (
	EndReasonTenantStopped        = 0
	EndReasonProviderClosed       = 1
	EndReasonTermOver             = 2
	EndReasonGovernanceRuling     = 3
	EndReasonCancelledBeforeStart = 4
	EndReasonAbandonedBeforeStart = 5
	leaseEndLen                   = 1 + 4
)

// LeaseEndReason reads the recorded end reason of a lease at the finalized head. found is false while the lease has
// not ended.
func (c *Client) LeaseEndReason(ctx context.Context, leaseID uint64) (reason byte, found bool, err error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], leaseID)
	value, found, err := c.rpc.Storage(ctx, blockchainbridge.MapStorageKey("Lease", "LeaseEnds", id[:]), head)
	if err != nil || !found {
		return 0, false, err
	}
	if len(value) != leaseEndLen {
		return 0, false, fmt.Errorf("tenantclient: LeaseEnds[%d] is %d bytes, expected %d", leaseID, len(value), leaseEndLen)
	}
	return value[0], true, nil
}

// CancelledUnstarted reports whether the lease was cancelled, or abandoned, before it started. Such a lease reads
// Created in its state, so the reason is what tells it apart.
func CancelledUnstarted(reason byte) bool {
	return reason == EndReasonCancelledBeforeStart || reason == EndReasonAbandonedBeforeStart
}

// The balance a database order needs, in the runtime's units: the lease's scheduling deposit, the record's deposit
// (ADR-076 Amendment 1) and an allowance for the fee of the signed record transaction. Measured on a local dev chain
// (runtime 46): creating the record cost 3 units beyond its 10-unit deposit, and removing it cost 2 units, so the
// allowance is 6, twice the create fee. It does NOT yet cover the schedule request's own fee, which Submit pays and
// which has not been measured on a chain with a provider; that fee must be added before the allowance is final.
const (
	recordDepositUnits uint64 = 10
	FeeAllowance       uint64 = 6
)

// RequiredDatabaseBalance is what the customer must hold free before a database order is paid. The scheduling deposit
// grows with the delivery locators, not with the spec, which never goes on chain.
func RequiredDatabaseBalance(locators int) uint64 {
	return GroupDepositPerReplica(locators) + recordDepositUnits + FeeAllowance
}
