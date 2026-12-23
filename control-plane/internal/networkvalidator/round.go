// Package networkvalidator implements ADR-013 slice 4
// (docs/adr/013-network-validator-daemon.md, tracked as issue #78): the
// Network Validator's continuous challenge loop -- discovering assigned
// (provider, dimension) work, calling an Agent's SolveChallenge over
// mTLS, scoring the result, and submitting evidence/closing rounds on
// pallet-network-validator. cmd/networkvalidator's `run` subcommand is a
// thin CLI wrapper around this package; the package itself has no
// dependency on flag parsing or os.Args so it stays testable.
package networkvalidator

import (
	"context"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// DefaultRoundLengthBlocks is this daemon's fallback round length: 100
// finalized blocks. At this runtime's ~3-second block time
// (MinimumPeriod=1500ms, SlotDuration=MinimumPeriodTimesTwo -- see
// blockchain/runtime/src/lib.rs), 100 blocks is ~5 minutes, a reasonable
// cadence for a challenge round: long enough that a committee-sized
// burst of SolveChallenge calls per round is not excessive load on any
// one Agent, short enough that reputation reacts to a provider's
// behavior within a few rounds rather than hours.
//
// *** Since ADR-047 §1 (issue #240) this is only a fallback. *** The
// round length is now a protocol constant: pallet-network-validator
// defines `round = block_number / RoundLength` with `RoundLength` a
// runtime constant (ValidatorRoundLength in blockchain/runtime/src/lib.rs,
// also 100), and rejects evidence/close_round calls whose round does not
// match the chain's. The daemon reads that constant back from runtime
// metadata (see ResolveRoundLength and
// blockchainbridge.NetworkValidatorRoundLength) instead of deriving
// rounds from a convention of its own -- the two sides can no longer
// disagree about which round a block belongs to.
//
// The fallback exists for chains that predate the constant (no
// RoundLength in metadata to read): those chains do not enforce the
// round window at all (that was the defect #240 fixes), so any
// self-consistent derivation works, and 100 preserves this daemon's
// historical behavior exactly. Because the runtime constant ships as
// 100, even a post-upgrade chain whose metadata cannot be parsed keeps
// the daemon in agreement with it. A failed read is always reported
// loudly by the caller -- never silently absorbed.
const DefaultRoundLengthBlocks = 100

// RoundLength is the round length in finalized blocks the loop derives
// rounds with. It is set from the chain's runtime constant at startup
// (see ResolveRoundLength), not from operator configuration: since
// ADR-047 §1 the runtime, not the daemon, defines what a round is, so an
// operator-chosen value that disagreed with the chain would only get its
// evidence rejected on-chain.
type RoundLength uint64

// Round derives the current round number from a finalized block number:
// round = finalizedBlockNumber / roundLengthBlocks (integer division).
// Round 0 covers blocks [0, roundLengthBlocks), round 1 covers
// [roundLengthBlocks, 2*roundLengthBlocks), and so on -- the exact
// formula pallet-network-validator's `current_round()` applies on-chain
// with the same RoundLength (the daemon reads it from the runtime's
// metadata), which is what makes daemon and chain agree on the round at
// every block boundary. roundLengthBlocks of 0 is treated as
// DefaultRoundLengthBlocks rather than dividing by zero, so a zero-value
// RoundLength (e.g. an unset config field) fails safe into the
// documented default instead of panicking.
func (length RoundLength) Round(finalizedBlockNumber uint64) uint64 {
	return finalizedBlockNumber / length.blocks()
}

// blocks is the length in blocks, with zero read as the default.
func (length RoundLength) blocks() uint64 {
	if length == 0 {
		return DefaultRoundLengthBlocks
	}
	return uint64(length)
}

// ResolveRoundLength reads the chain's RoundLength runtime constant
// (ADR-047 §1, issue #240) through blockchainbridge and returns it as
// the loop's RoundLength. When the read fails -- a pre-upgrade chain
// without the constant, an unreachable node, metadata this client cannot
// parse -- it returns DefaultRoundLengthBlocks together with the
// underlying error, so the caller can (and must) warn loudly instead of
// pretending the value came from the chain. See DefaultRoundLengthBlocks'
// doc comment for why falling back is safe on both pre-upgrade and
// post-upgrade chains.
func ResolveRoundLength(ctx context.Context, chain *blockchainbridge.RPCClient) (RoundLength, error) {
	length, err := chain.NetworkValidatorRoundLength(ctx)
	if err != nil {
		return RoundLength(DefaultRoundLengthBlocks), err
	}
	return RoundLength(length), nil
}

// ResolveMinQuorum reads the chain's MinQuorum runtime constant. When the
// read fails it returns the value the runtime ships with, together with the
// error, so the caller can warn.
func ResolveMinQuorum(ctx context.Context, chain *blockchainbridge.RPCClient) (uint32, error) {
	quorum, err := chain.NetworkValidatorQuorum(ctx)
	if err != nil {
		return blockchainbridge.NetworkValidatorMinQuorum, err
	}
	return quorum, nil
}
