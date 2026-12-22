package tenantclient

import (
	"context"
	"fmt"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// ProviderEd25519 reads the Ed25519 key the chain holds for a provider at the
// finalized head: pallet_provider_registry::Providers[provider].public_key. The
// record is SCALE-encoded as owner (32) then public_key (32) then status. Not found
// means the provider is not registered on this chain.
func (c *Client) ProviderEd25519(ctx context.Context, provider [32]byte) ([32]byte, bool, error) {
	var key [32]byte
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return key, false, err
	}
	storageKey := blockchainbridge.MapStorageKey("ProviderRegistry", "Providers", provider[:])
	value, found, err := c.rpc.Storage(ctx, storageKey, head)
	if err != nil || !found {
		return key, false, err
	}
	if len(value) < 64 {
		return key, false, fmt.Errorf("tenantclient: Providers record is %d bytes, expected at least 64", len(value))
	}
	copy(key[:], value[32:64])
	return key, true, nil
}
