package blockchainbridge

// ADR-047 Amendment 3: a round's committee is drawn from the active set as
// it stood at the round's first block, which pallet-network-validator
// stores in RoundValidators[round] next to RoundSeed[round] and prunes
// with it. Anything that mirrors committee() off-chain must draw from the
// same list.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// CommitteeCandidatesAt returns the list committee() draws from for round
// at blockHash: the stored set of the round, or the live
// ActiveValidatorSet for a round without one (round 0), which is the
// pallet's own fallback. A read failure is an error, never a fallback.
func (c *RPCClient) CommitteeCandidatesAt(ctx context.Context, blockHash string, round uint64) ([][32]byte, error) {
	value, found, err := c.Storage(ctx, roundValidatorsStorageKey(round), blockHash)
	if err != nil {
		return nil, fmt.Errorf("read RoundValidators[%d]: %w", round, err)
	}
	if !found {
		return c.ActiveNetworkValidators(ctx, blockHash)
	}
	return decodeAccountIdVec(value)
}

// roundValidatorsStorageKey addresses RoundValidators[round], a
// Twox64Concat map like RoundSeed (see roundSeedStorageKey).
func roundValidatorsStorageKey(round uint64) string {
	key := append(twox128([]byte("NetworkValidator")), twox128([]byte("RoundValidators"))...)
	roundEncoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(roundEncoded, round)
	key = append(key, twox64(roundEncoded)...)
	key = append(key, roundEncoded...)
	return "0x" + hex.EncodeToString(key)
}
