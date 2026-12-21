package blockchainbridge

// ADR-049 Amendment 4: a validator takes part in governance once the sitting
// validators have admitted it, on proposals created from then on.
// Governance::Members[account] holds the first proposal id it may vote on; it
// counts only while the account is also an active validator.

import (
	"context"
	"encoding/binary"
	"fmt"
)

// governanceMemberStorageKey is Governance::Members[account], a
// Blake2_128Concat map keyed by the 32-byte account.
func governanceMemberStorageKey(account [32]byte) string {
	return MapStorageKey("Governance", "Members", account[:])
}

// GovernanceMembership reads account's admission at blockHash: the first
// proposal id it may vote on, and false if it is not admitted.
func (c *RPCClient) GovernanceMembership(ctx context.Context, account [32]byte, blockHash string) (uint32, bool, error) {
	value, found, err := c.Storage(ctx, governanceMemberStorageKey(account), blockHash)
	if err != nil || !found {
		return 0, false, err
	}
	if len(value) != 4 {
		return 0, false, fmt.Errorf("Governance.Members entry is %d bytes, want 4 (a u32)", len(value))
	}
	return binary.LittleEndian.Uint32(value), true, nil
}

// FinalizedGovernanceMembership is GovernanceMembership at the finalized head.
func (c *RPCClient) FinalizedGovernanceMembership(ctx context.Context, account [32]byte) (uint32, bool, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	return c.GovernanceMembership(ctx, account, head)
}
