package tenantclient

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// refusalReason reads the finalized blocks since fromBlock for the submitted extrinsic. When the chain
// included it and refused it, it returns the chain's name for the reason. It returns "" when the extrinsic is
// not yet included, dispatched, or cannot be read, and the caller keeps its own message.
func (c *Client) refusalReason(ctx context.Context, submitted string, fromBlock uint64) string {
	raw, err := hex.DecodeString(strings.TrimPrefix(submitted, "0x"))
	if err != nil || len(raw) != 32 {
		return ""
	}
	outcome, err := blockchainbridge.FinalizedInclusion(ctx, c.rpc, [32]byte(raw), fromBlock)
	if err != nil || !outcome.Included {
		return ""
	}
	return outcome.FailureReason
}

// RefusalMessage says, for a chain refusal of an order, what the chain refused and what the customer can do.
// Every refusal of a dispatched order charges only the transaction fee, and writes no lease or escrow.
func RefusalMessage(reason string) string {
	const feeOnly = "Only the transaction fee was charged; no lease or escrow was created."
	switch reason {
	case "Scheduling.NoEligibleProvider":
		return "the chain refused the order: no provider matches what it asks for (its CPU, memory, disk, " +
			"virtualization or zone, or the reputation floor). Lower the order, or try again later when a provider " +
			"with room is online. " + feeOnly
	case "Scheduling.OnChainSchedulingDisabled":
		return "the chain refused the order: on-chain scheduling is switched off on this network, so no provider " +
			"can be chosen yet. " + feeOnly
	case "Scheduling.InsufficientDepositFunds":
		return "the chain refused the order: your account's free balance does not cover the order's deposit. Add " +
			"funds, then submit again. " + feeOnly
	case "Scheduling.TooManyPendingLeases":
		return "the chain refused the order: your account already has too many orders waiting for a provider. " +
			"Wait for some to be placed, then try again. Only the transaction fee was charged."
	case "Scheduling.InvalidMinReputationBps", "Scheduling.InvalidSpecVersion":
		return fmt.Sprintf("the chain refused the order: one of its settings is out of range (%s). Fix it and "+
			"submit again. Only the transaction fee was charged.", reason)
	}
	return fmt.Sprintf("the chain refused the order (%s). %s", reason, feeOnly)
}

// CancelRefusalMessage says why the chain refused to cancel an unstarted lease. The lease is still there after
// such a refusal, so the message never says that nothing exists.
func CancelRefusalMessage(leaseID uint64, reason string) string {
	const unchanged = "This request did not change the lease or its deposit, and only the transaction fee was charged."
	switch reason {
	case "Scheduling.AlreadyDeployConfirmed", "Scheduling.LeaseNotCancellable":
		return fmt.Sprintf("the chain refused to cancel lease %d: it is no longer waiting to start. It may be running "+
			"and billed: stop it again. %s", leaseID, unchanged)
	case "Scheduling.NotTheLeaseConsumer":
		return fmt.Sprintf("the chain refused to cancel lease %d: this key is not its customer's. Stop it with the "+
			"key that ordered it. %s", leaseID, unchanged)
	case "Scheduling.UnknownLease":
		return fmt.Sprintf("the chain refused to cancel lease %d: it is not waiting for a provider, so it may already "+
			"be cancelled. Check it with tenantctl status. %s", leaseID, unchanged)
	}
	return fmt.Sprintf("the chain refused to cancel lease %d (%s). It may still start: stop it again. %s",
		leaseID, reason, unchanged)
}
