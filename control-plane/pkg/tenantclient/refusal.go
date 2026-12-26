package tenantclient

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// scheduleRefusal reads the finalized blocks since fromBlock for the submitted schedule_workload. When the
// chain included the order and refused it, it returns the reason in plain words. It returns nil when the
// order is not yet included, dispatched, or cannot be read, and the caller keeps its own message.
func (c *Client) scheduleRefusal(ctx context.Context, submitted string, fromBlock uint64) error {
	raw, err := hex.DecodeString(strings.TrimPrefix(submitted, "0x"))
	if err != nil || len(raw) != 32 {
		return nil
	}
	var hash [32]byte
	copy(hash[:], raw)
	outcome, err := blockchainbridge.FinalizedInclusion(ctx, c.rpc, hash, fromBlock)
	if err != nil || !outcome.Included || outcome.FailureReason == "" {
		return nil
	}
	return errors.New(RefusalMessage(outcome.FailureReason))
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
	case "Scheduling.WorkloadIdTaken":
		return "the chain refused the order: this workload id already belongs to another order. Submit again " +
			"with a new --workload-id. Only the transaction fee was charged."
	case "Scheduling.TooManyPendingLeases":
		return "the chain refused the order: your account already has too many orders waiting for a provider. " +
			"Wait for some to be placed, then try again. Only the transaction fee was charged."
	case "Scheduling.InvalidMinReputationBps", "Scheduling.InvalidSpecVersion":
		return fmt.Sprintf("the chain refused the order: one of its settings is out of range (%s). Fix it and "+
			"submit again. Only the transaction fee was charged.", reason)
	}
	return fmt.Sprintf("the chain refused the request (%s). %s", reason, feeOnly)
}
