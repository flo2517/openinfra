package blockchainbridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"
)

// NewRegistrarFromSeed returns a signing registrar for an Ed25519 seed, as NewRegistrarFromPKCS8File does for a PEM key.
// The tenant's key rotation (tenantctl keys rotate) uses it; the call it sends is the same one the provider's
// rotate-key sends (ADR-049 Amendment 6).
func NewRegistrarFromSeed(rpc *RPCClient, seed []byte) (*Registrar, error) {
	if rpc == nil {
		return nil, errors.New("Substrate RPC client is required")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing seed must be 32 bytes")
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	registrar := &Registrar{rpc: rpc, privateKey: privateKey, pollInterval: 500 * time.Millisecond}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))
	return registrar, nil
}

// FinalizedFreeBalance is the free balance of account at the finalized head, in the runtime's Balance unit.
func FinalizedFreeBalance(ctx context.Context, rpc *RPCClient, account [32]byte) (uint64, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	return freeBalanceAt(ctx, rpc, account, head)
}
