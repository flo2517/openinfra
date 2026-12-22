package blockchainbridge

import (
	"context"
	"fmt"
)

// ProviderRegistry::ProviderStatus, in the pallet's variant order.
const (
	ProviderStatusRegistered uint8 = 0
	ProviderStatusVerified   uint8 = 1
	ProviderStatusActive     uint8 = 2
	ProviderStatusSuspended  uint8 = 3
	ProviderStatusRemoved    uint8 = 4
)

// decodeProviderStatus reads a finalized ProviderRegistry::Providers value:
// owner (32 bytes) || public_key (32 bytes) || status (1 byte, the variant).
func decodeProviderStatus(value []byte) (uint8, error) {
	if len(value) != 65 {
		return 0, fmt.Errorf("blockchainbridge: a Providers value is %d bytes, want 65", len(value))
	}
	status := value[64]
	if status > ProviderStatusRemoved {
		return 0, fmt.Errorf("blockchainbridge: unknown ProviderStatus variant %d", status)
	}
	return status, nil
}

// FinalizedProviderStatus returns the finalized status of provider, and
// whether the provider is registered at all. Absent is found=false, not an
// error.
func (c *RPCClient) FinalizedProviderStatus(ctx context.Context, provider [32]byte) (uint8, bool, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	value, found, err := c.Storage(ctx, providerStorageKey(provider), head)
	if err != nil {
		return 0, false, err
	}
	if !found {
		return 0, false, nil
	}
	status, err := decodeProviderStatus(value)
	if err != nil {
		return 0, false, err
	}
	return status, true, nil
}
