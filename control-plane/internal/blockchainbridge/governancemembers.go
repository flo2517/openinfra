package blockchainbridge

// ADR-049 Amendment 4: a validator takes part in governance once the sitting
// validators have admitted it, on proposals created from then on.
// Governance::Members[account] holds the first proposal id it may vote on; it
// gives a vote only while the account is also an active validator. While fewer
// than the floor are, the suspended members still count in the electorate.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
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

// maxGovernanceMembers is above the runtime's cap on members (MaxVotes, 256),
// so one page holds them all.
const maxGovernanceMembers = 1000

// suspendedGovernanceMembers counts the members admitted before proposalID
// whose validator record is Suspended at blockHash.
func (c *RPCClient) suspendedGovernanceMembers(ctx context.Context, proposalID uint32, blockHash string) (int, error) {
	prefix := "0x" + hex.EncodeToString(append(twox128([]byte("Governance")), twox128([]byte("Members"))...))
	keys, err := c.stateGetKeysPaged(ctx, prefix, maxGovernanceMembers, "", blockHash)
	if err != nil {
		return 0, fmt.Errorf("list Governance.Members: %w", err)
	}
	count := 0
	for _, key := range keys {
		raw, err := decodeHex(key)
		// prefix(32) ++ blake2_128(account)(16) ++ account(32).
		if err != nil || len(raw) != 80 {
			return 0, fmt.Errorf("Governance.Members key %q has an unexpected shape", key)
		}
		account := [32]byte(raw[48:])
		first, found, err := c.GovernanceMembership(ctx, account, blockHash)
		if err != nil {
			return 0, err
		}
		if !found || first > proposalID {
			continue
		}
		value, found, err := c.Storage(ctx, validatorStorageKey(account), blockHash)
		if err != nil {
			return 0, err
		}
		if !found {
			continue
		}
		record, err := decodeValidatorRecord(value)
		if err != nil {
			return 0, err
		}
		if record.Status == ValidatorSuspended {
			count++
		}
	}
	return count, nil
}

// FinalizedGovernanceMembership is GovernanceMembership at the finalized head.
func (c *RPCClient) FinalizedGovernanceMembership(ctx context.Context, account [32]byte) (uint32, bool, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	return c.GovernanceMembership(ctx, account, head)
}
