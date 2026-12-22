package blockchainbridge

import (
	"context"
	"errors"
)

// ProviderRegistry::ProviderStatus, in the pallet's variant order.
const (
	ProviderStatusRegistered uint8 = 0
	ProviderStatusVerified   uint8 = 1
	ProviderStatusActive     uint8 = 2
	ProviderStatusSuspended  uint8 = 3
	ProviderStatusRemoved    uint8 = 4
)

// errInvalidProviderRecord is the refusal for a Providers value whose identity
// fields do not name the account it was read for. The existing readers use the
// same text, so it stays identical.
var errInvalidProviderRecord = errors.New("provider registry returned an invalid identity record")

// decodeProviderRecord reads a finalized ProviderRegistry::Providers value for
// account: owner (32 bytes) || public_key (32 bytes) || status (1 byte). Both
// identity fields must equal the account (KS3); the status byte is returned as
// stored. Every reader of this record uses this function.
func decodeProviderRecord(account [32]byte, value []byte) (uint8, error) {
	if len(value) != 65 {
		return 0, errInvalidProviderRecord
	}
	for i := 0; i < 32; i++ {
		if value[i] != account[i] || value[32+i] != account[i] {
			return 0, errInvalidProviderRecord
		}
	}
	return value[64], nil
}

// FinalizedProviderStatuses returns the finalized status of every registered
// provider, keyed by account. It reads one finalized head for the whole set.
// A provider whose record fails the identity check fails the whole read: a
// partial map would let an invalid entry pass as absent.
func (c *RPCClient) FinalizedProviderStatuses(ctx context.Context) (map[[32]byte]uint8, error) {
	accounts, err := c.FinalizedProviderAccounts(ctx)
	if err != nil {
		return nil, err
	}
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	statuses := make(map[[32]byte]uint8, len(accounts))
	for _, account := range accounts {
		value, found, err := c.Storage(ctx, providerStorageKey(account), head)
		if err != nil {
			return nil, err
		}
		if !found {
			// Listed by the key scan but gone at this head: not registered.
			continue
		}
		status, err := decodeProviderRecord(account, value)
		if err != nil {
			return nil, err
		}
		statuses[account] = status
	}
	return statuses, nil
}
