package blockchainbridge

import (
	"encoding/binary"

	"golang.org/x/crypto/blake2b"
)

// NetworkValidatorTargetCommitteeSize mirrors the runtime's
// ValidatorTargetCommitteeSize constant (blockchain/runtime/src/lib.rs,
// wired to pallet_network_validator::Config::TargetCommitteeSize). Like
// this package's other runtime-shape constants (supportedSpecVersion,
// the various pallet/call indices in registrar.go and
// networkvalidatorregistrar.go), this is a value this Go code must be
// kept in sync with by hand -- there is no runtime API this off-chain
// client can query it from at the safe RPC surface this project uses
// (state_getMetadata would expose it, but nothing here parses metadata
// today; hard-coding it here matches the existing pattern rather than
// introducing a new one for a single constant).
const NetworkValidatorTargetCommitteeSize uint32 = 5

// NetworkValidatorMinQuorum mirrors the runtime's ValidatorMinQuorum
// constant (wired to pallet_network_validator::Config::MinQuorum): the
// number of independent submissions close_round requires before it will
// aggregate a round. Hand-synced for the same reason as
// NetworkValidatorTargetCommitteeSize above.
//
// Note this is *not* the committee size: the committee is who was asked
// (5), the quorum is how many answers suffice (3), so a round can close
// with two assigned validators never having submitted.
const NetworkValidatorMinQuorum uint32 = 3

// NetworkValidatorCloseWindowRounds mirrors the pallet's
// ROUND_CLOSE_WINDOW_ROUNDS: close_round is refused more than this many
// rounds after the round it closes. Hand-synced like the constants above.
const NetworkValidatorCloseWindowRounds uint64 = 3

// Committee replicates pallet-network-validator::Pallet::committee's
// selection bit-for-bit (blockchain/pallets/network-validator/src/lib.rs,
// ADR-047 §2). It is a pure function of public inputs -- assignment is
// publicly computable once the active validator set, the round number,
// and (since ADR-047 §2) the round's seed are known -- so this Go port
// needs no chain call beyond having already read those inputs (e.g. via
// LatestActiveNetworkValidators / RoundSeedAt) at some finalized block.
//
// seed is the round's committee seed (ADR-047 §2's RoundSeed[round]):
//
//   - nil -- the round has no stored seed (round 0, or the round in
//     progress when the seed mechanism's runtime upgrade landed): the
//     pre-§2 draw blake2_256(provider ++ round ++ nth), byte-identical
//     to the vectors this port pinned before the seed existed
//     (TestCommitteeMatchesRustGoldenVector) and to the pallet's own
//     fallback for unseeded rounds.
//   - present -- blake2_256(provider ++ round ++ nth ++ seed), so the
//     committee for a round cannot be computed before that round
//     starts (the seed is the parent hash of its first block, written
//     on-chain by the pallet's on_initialize hook).
//
// The byte layout is confirmed against the pallet's committee() itself:
// the draw hashes the SCALE encoding of the tuple
// (provider: AccountId32, round: u64, nth: u32, seed: H256) -- SCALE
// tuples concatenate their fields, so provider (32 raw bytes) ++ round
// (u64 little-endian) ++ nth (u32 little-endian) ++ seed (32 raw bytes),
// blake2_256 of that; the first 8 bytes read little-endian are the index
// into the remaining candidates. The reference vectors pinned by
// blockchain/runtime/src/lib.rs's round_seed_committee_reference_vectors
// (captured from the REAL pallet with 32-byte accounts) and by
// TestCommitteeSeededFormulaMatchesPalletReferenceVectors below cover
// both forms.
//
// activeValidators must be in the exact order ActiveValidatorSet's
// on-chain BoundedVec holds them (insertion order, order-preserving
// removals) -- the pallet's own doc comment on leave_active_set explains
// why a swap_remove would have silently reshuffled assignments, which is
// precisely why the runtime doesn't use one; this port must read the set
// with that same ordering guarantee (ActiveNetworkValidators/
// LatestActiveNetworkValidators already provide it, see networkvalidator.go).
//
// Algorithm (verified byte-for-byte against a real 32-byte-AccountId32
// pallet run -- see committee_test.go's doc comment for how the golden
// vectors were captured):
//
//  1. candidates := activeValidators with provider filtered out.
//  2. wanted := min(targetCommitteeSize, len(candidates)).
//  3. for nth in 0..wanted:
//     seed := blake2_256(provider ++ le_u64(round) ++ le_u32(nth) ++ seed_bytes_if_present)
//     index := le_u64(seed[0:8]) % len(candidates)
//     committee = append(committee, candidates[index])
//     candidates = candidates with index removed (order-preserving,
//     i.e. Vec::remove semantics -- draw without replacement)
func Committee(provider [32]byte, round uint64, activeValidators [][32]byte, targetCommitteeSize uint32, seed *[32]byte) [][32]byte {
	candidates := make([][32]byte, 0, len(activeValidators))
	for _, candidate := range activeValidators {
		if candidate != provider {
			candidates = append(candidates, candidate)
		}
	}
	wanted := int(targetCommitteeSize)
	if wanted > len(candidates) {
		wanted = len(candidates)
	}
	committee := make([][32]byte, 0, wanted)
	for nth := 0; nth < wanted; nth++ {
		seedDigest := committeeSeed(provider, round, uint32(nth), seed)
		index := binary.LittleEndian.Uint64(seedDigest[:8]) % uint64(len(candidates))
		committee = append(committee, candidates[index])
		// Vec::remove(index): shift everything after index down by one,
		// preserving the relative order of what remains -- not a
		// swap_remove, matching the pallet exactly (see doc comment above).
		candidates = append(candidates[:index], candidates[index+1:]...)
	}
	return committee
}

// IsAssigned reports whether validator holds a committee slot for
// (provider, round) under the same committee() computation, mirroring the
// pallet's own is_assigned helper -- used by the challenge loop to decide
// locally, with no extra chain call beyond the round's seed read, whether
// this validator process should challenge a given provider this round.
// seed follows Committee's: nil = the pre-§2 draw, present = ADR-047 §2's
// seeded draw.
func IsAssigned(validator, provider [32]byte, round uint64, activeValidators [][32]byte, targetCommitteeSize uint32, seed *[32]byte) bool {
	for _, member := range Committee(provider, round, activeValidators, targetCommitteeSize, seed) {
		if member == validator {
			return true
		}
	}
	return false
}

// committeeSeed reproduces blake2_256(SCALE_encode((provider: AccountId32,
// round: u64, nth: u32, seed: H256))). SCALE-encoding a tuple is just the
// concatenation of each field's own encoding: AccountId32 is 32 raw
// bytes, u64/u32 are fixed-width little-endian -- no compact encoding,
// no length prefix (this isn't a Vec/BoundedVec) -- and H256 is 32 raw
// bytes. A nil seed reproduces the pre-§2 tuple (provider, round, nth)
// exactly: the 32 seed bytes are simply absent, byte-for-byte the old
// formula. blake2_256 is Substrate's name for blake2b with a 32-byte
// (256-bit) digest.
func committeeSeed(provider [32]byte, round uint64, nth uint32, seed *[32]byte) [32]byte {
	input := make([]byte, 0, 32+8+4+32)
	input = append(input, provider[:]...)
	input = binary.LittleEndian.AppendUint64(input, round)
	input = binary.LittleEndian.AppendUint32(input, nth)
	if seed != nil {
		input = append(input, seed[:]...)
	}
	return blake2b.Sum256(input)
}
