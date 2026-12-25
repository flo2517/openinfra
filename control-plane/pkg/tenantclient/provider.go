package tenantclient

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/providerkey"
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

// KeyInForce reads the key that signs for account and its rotation counter at one finalized head:
// Keys::CurrentKey (the account's own key until it has rotated) and Keys::Rotations (0 before the first
// change). A value of the wrong length is an error, never a guess.
func (c *Client) KeyInForce(ctx context.Context, account [32]byte) (providerkey.ChainKey, error) {
	out := providerkey.ChainKey{Present: account}
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return out, err
	}
	current, found, err := c.rpc.Storage(ctx, blockchainbridge.MapStorageKey("Keys", "CurrentKey", account[:]), head)
	if err != nil {
		return out, err
	}
	if found {
		if len(current) != 32 {
			return out, fmt.Errorf("tenantclient: Keys.CurrentKey is %d bytes, want 32", len(current))
		}
		copy(out.Present[:], current)
	}
	rotations, found, err := c.rpc.Storage(ctx, blockchainbridge.MapStorageKey("Keys", "Rotations", account[:]), head)
	if err != nil {
		return out, err
	}
	if found {
		if len(rotations) != 4 {
			return out, fmt.Errorf("tenantclient: Keys.Rotations is %d bytes, want 4", len(rotations))
		}
		out.Rotations = uint64(binary.LittleEndian.Uint32(rotations))
	}
	return out, nil
}
