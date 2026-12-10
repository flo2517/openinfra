package blockchainbridge

// ADR-047 §2 (issue #231, owner review PR #308): reading a round's
// committee seed from the chain. pallet-network-validator's on_initialize
// hook stores RoundSeed[round] = parent_hash at each round's first block
// (one bounded write per round, pruned after the closing window); the
// committee draw folds the seed in (blake2_256((provider, round, nth,
// RoundSeed[round]))), so any tool that mirrors committee() off-chain --
// the validator daemon's assignment loop, the dashboard's open-round
// view -- must read the same seed the chain will use.
//
// An ABSENT seed is a legitimate state, not an error: round 0 (its first
// block is genesis, which never runs on_initialize) and the round in
// progress when the mechanism's runtime upgrade landed have no seed, and
// the pallet itself falls back to the pre-§2 draw for them. RoundSeedAt
// returns (nil, nil) for those; callers pass nil to Committee/IsAssigned,
// which reproduces the pre-§2 formula byte-for-byte. An RPC FAILURE is
// different -- it means the seed is unknown, not absent -- and is
// returned as an error so callers can retry (the daemon) or degrade
// visibly (the dashboard).

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// RoundSeedAt reads pallet-network-validator's RoundSeed map at
// blockHash (callers pass the finalized head they already have, e.g.
// from FinalizedHead, to avoid a redundant RPC round trip) and returns
// the round's 32-byte committee seed. A round with no stored seed --
// round 0, or the round in progress when the seed mechanism landed --
// yields (nil, nil): the chain's own pre-§2 fallback, which
// Committee/IsAssigned mirror when handed a nil seed. Read-only: it
// never submits anything.
func (c *RPCClient) RoundSeedAt(ctx context.Context, blockHash string, round uint64) (*[32]byte, error) {
	value, found, err := c.Storage(ctx, roundSeedStorageKey(round), blockHash)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	if len(value) != 32 {
		return nil, fmt.Errorf("RoundSeed value has an unexpected encoded length %d (want 32: the block hash)", len(value))
	}
	var seed [32]byte
	copy(seed[:], value)
	return &seed, nil
}

// FinalizedRoundSeed resolves the current finalized head and reads
// RoundSeedAt there -- the convenience form callers that don't otherwise
// need a specific block hash should use, mirroring
// LatestActiveNetworkValidators's role for the active set.
func (c *RPCClient) FinalizedRoundSeed(ctx context.Context, round uint64) (*[32]byte, error) {
	head, err := c.FinalizedHead(ctx)
	if err != nil {
		return nil, err
	}
	return c.RoundSeedAt(ctx, head, round)
}

// roundSeedStorageKey builds the state_getStorage key for
// RoundSeed[round]. The pallet declares it as
//
//	#[pallet::storage]
//	pub type RoundSeed<T: Config> =
//	    StorageMap<_, Twox64Concat, u64, <T as frame_system::Config>::Hash, OptionQuery>;
//
// so the key is the pallet/item prefix -- twox128("NetworkValidator") ++
// twox128("RoundSeed"), the same convention networkValidatorStorageKey
// relies on -- followed by the u64 key's Twox64Concat hasher output
// (twox64 of the raw little-endian encoding) immediately followed by
// that raw encoding (the "Concat" half of the hasher's name), exactly as
// networkValidatorRoundKey composes the NMaps' key components. "NetworkValidator"
// must match the pallet's identifier in construct_runtime! exactly; both
// names and the hasher are pinned against the runtime's own declarations
// by the committed golden fixture
// provider-agent/crates/agent-chain/testdata/runtime-fixtures/
// round_seed_storage_key.bin and roundseed_test.go's
// TestRoundSeedStorageKeyMatchesTheRuntimeGoldenFixture.
func roundSeedStorageKey(round uint64) string {
	key := append(twox128([]byte("NetworkValidator")), twox128([]byte("RoundSeed"))...)
	roundEncoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(roundEncoded, round)
	key = append(key, twox64(roundEncoded)...)
	key = append(key, roundEncoded...)
	return "0x" + hex.EncodeToString(key)
}
