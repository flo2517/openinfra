package blockchainbridge

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/blake2b"
)

// ProviderRewardPoints reads pallet-rewards' RewardBalances map at
// blockHash for provider (its raw 32-byte on-chain account, the same key
// the registrar registers -- not the sha256-derived provider_id used in
// Postgres and on the dashboard).
//
// RewardBalances is declared ValueQuery, so a provider that has never
// been credited simply has no storage entry: absence means zero points,
// not a missing record. This returns 0 for that case rather than a
// found=false flag, because on-chain "no entry" and "zero points" are the
// same statement here -- unlike ReputationVectors (OptionQuery), where
// "not yet scored" is genuinely distinct from a score of zero and
// ProviderReputationVector reports it as such.
//
// A read *failure* stays an error and is never flattened into 0. An
// operator looking at an earnings figure must be able to tell "this
// provider has earned nothing" from "we could not ask the chain", which
// is the same false-green rule the rest of this bridge follows.
func (c *RPCClient) ProviderRewardPoints(ctx context.Context, provider [32]byte, blockHash string) (uint64, error) {
	value, found, err := c.Storage(ctx, rewardBalanceStorageKey(provider), blockHash)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	return decodeRewardPoints(value)
}

// LatestProviderRewardPoints resolves the current finalized head and
// reads ProviderRewardPoints at it, for callers with no reason to pin a
// specific block (the dashboard's provider view).
func (c *RPCClient) LatestProviderRewardPoints(ctx context.Context, provider [32]byte) (uint64, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	return c.ProviderRewardPoints(ctx, provider, head)
}

func rewardBalanceStorageKey(provider [32]byte) string {
	return mapStorageKey("Rewards", "RewardBalances", provider)
}

// decodeRewardPoints decodes pallet_rewards::RewardPoints, a plain u64 --
// fixed width, little-endian, no compact prefix, matching every other
// plain-scalar decode in this package.
func decodeRewardPoints(data []byte) (uint64, error) {
	if len(data) != 8 {
		return 0, errors.New("reward points have an unexpected encoded length")
	}
	return binary.LittleEndian.Uint64(data), nil
}

// processedLeaseStorageKey is pallet-rewards' ProcessedLeases[lease_id] key: a
// Blake2_128Concat map over the u64 lease id, like escrowStorageKey.
func processedLeaseStorageKey(leaseID uint64) string {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, leaseID)
	key := append(twox128([]byte("Rewards")), twox128([]byte("ProcessedLeases"))...)
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(encoded)
	key = append(key, digest.Sum(nil)...)
	key = append(key, encoded...)
	return "0x" + hex.EncodeToString(key)
}

// LatestProcessedLeasePoints reads the points the pallet credited for a lease at
// the current finalized head. ProcessedLeases is OptionQuery: found=false means no
// record, which is a failure for a settled lease, not zero points.
func (c *RPCClient) LatestProcessedLeasePoints(ctx context.Context, leaseID uint64) (uint64, bool, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	value, found, err := c.Storage(ctx, processedLeaseStorageKey(leaseID), head)
	if err != nil || !found {
		return 0, found, err
	}
	points, err := decodeRewardPoints(value)
	return points, true, err
}
