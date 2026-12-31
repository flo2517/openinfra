package blockchainbridge

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/openinfra/network/internal/tenantcall"
)

// anchorChain is the read surface ChainAnchorVerifier needs from a Substrate
// node. *RPCClient implements it.
type anchorChain interface {
	FinalizedHead(ctx context.Context) (string, error)
	HeaderAt(ctx context.Context, hash string) (Header, error)
	BlockHashAt(ctx context.Context, number uint64) (string, bool, error)
	Storage(ctx context.Context, key, blockHash string) ([]byte, bool, error)
}

// ChainAnchorVerifier answers ADR-039 §5's question for eventlog's chain
// anchors: does pallet_lease::Leases[lease_id] exist at exactly this block
// hash, and is that block finalized on the canonical chain? It fails closed.
// An RPC error is returned as an error, never as "not anchored" or "anchored".
type ChainAnchorVerifier struct {
	chain anchorChain
}

// NewChainAnchorVerifier builds a verifier over a Substrate node client.
func NewChainAnchorVerifier(chain anchorChain) *ChainAnchorVerifier {
	return &ChainAnchorVerifier{chain: chain}
}

// LeaseExistsAtBlock reports whether leaseID is a finalized lease at
// blockHash. It returns false, with no error, when the block is above the
// finalized head, when it is not the canonical block at its height, or when
// the lease is absent at that block.
func (v *ChainAnchorVerifier) LeaseExistsAtBlock(leaseID uint64, blockHash [32]byte) (bool, error) {
	_, found, err := v.leaseAtBlock(leaseID, blockHash)
	return found, err
}

// LeaseProviderAtBlock returns the provider account the lease names at
// blockHash, under the same finality and canonical-chain rules as
// LeaseExistsAtBlock. A record it cannot decode is an error, never an answer.
func (v *ChainAnchorVerifier) LeaseProviderAtBlock(leaseID uint64, blockHash [32]byte) ([32]byte, bool, error) {
	value, found, err := v.leaseAtBlock(leaseID, blockHash)
	if err != nil || !found {
		return [32]byte{}, false, err
	}
	lease, err := tenantcall.DecodeLease(value)
	if err != nil {
		return [32]byte{}, false, fmt.Errorf("decode lease at anchor block: %w", err)
	}
	return lease.Provider, true, nil
}

// leaseAtBlock reads the raw lease record at a finalized canonical block.
func (v *ChainAnchorVerifier) leaseAtBlock(leaseID uint64, blockHash [32]byte) ([]byte, bool, error) {
	ctx := context.Background()
	hash := "0x" + hex.EncodeToString(blockHash[:])
	header, err := v.chain.HeaderAt(ctx, hash)
	if err != nil {
		return nil, false, fmt.Errorf("read anchor block header: %w", err)
	}
	height, err := parseHeight(header.Number)
	if err != nil {
		return nil, false, err
	}
	finalizedHash, err := v.chain.FinalizedHead(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("read finalized head: %w", err)
	}
	finalized, err := v.chain.HeaderAt(ctx, finalizedHash)
	if err != nil {
		return nil, false, fmt.Errorf("read finalized header: %w", err)
	}
	finalizedHeight, err := parseHeight(finalized.Number)
	if err != nil {
		return nil, false, err
	}
	if height > finalizedHeight {
		return nil, false, nil
	}
	canonical, found, err := v.chain.BlockHashAt(ctx, height)
	if err != nil {
		return nil, false, fmt.Errorf("read canonical block hash: %w", err)
	}
	if !found || !strings.EqualFold(canonical, hash) {
		return nil, false, nil
	}
	value, exists, err := v.chain.Storage(ctx, LeaseStorageKey(leaseID), hash)
	var refused *RPCError
	if errors.As(err, &refused) {
		// The node answered but can't read that block's state: a node that prunes keeps only its last
		// blocks' states. The chain never removes a lease and never changes its provider or its start,
		// so the finalized record of a lease that had started to exist by that height answers the same.
		return v.leaseSinceBlock(ctx, leaseID, height, finalizedHash)
	}
	if err != nil {
		return nil, false, fmt.Errorf("read lease at anchor block: %w", err)
	}
	return value, exists && len(value) > 0, nil
}

// leaseSinceBlock reads the lease at the finalized head and accepts it only if it was created at or
// before height.
func (v *ChainAnchorVerifier) leaseSinceBlock(ctx context.Context, leaseID, height uint64, finalizedHash string) ([]byte, bool, error) {
	value, exists, err := v.chain.Storage(ctx, LeaseStorageKey(leaseID), finalizedHash)
	if err != nil {
		return nil, false, fmt.Errorf("read lease at the finalized head: %w", err)
	}
	if !exists || len(value) == 0 {
		return nil, false, nil
	}
	lease, err := tenantcall.DecodeLease(value)
	if err != nil {
		return nil, false, fmt.Errorf("decode lease at the finalized head: %w", err)
	}
	return value, uint64(lease.Start) <= height, nil
}

func parseHeight(number string) (uint64, error) {
	height, err := strconv.ParseUint(strings.TrimPrefix(number, "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("parse block number %q: %w", number, err)
	}
	return height, nil
}
