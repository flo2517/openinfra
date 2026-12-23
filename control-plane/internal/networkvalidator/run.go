package networkvalidator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// DefaultPollInterval polls the finalized head roughly once per block.
// This runtime's block time is ~3s (MinimumPeriod=1500ms,
// SlotDuration=MinimumPeriodTimesTwo -- blockchain/runtime/src/lib.rs);
// polling faster than that wastes RPC calls without seeing new state
// sooner, polling much slower delays noticing a new round or a newly
// registered provider. Unlike Registrar's ~500ms pollInterval (built for
// tight "wait for this exact state transition" loops around a single
// extrinsic), this loop's poll cadence only needs to keep up with block
// production, not react within a fraction of a block.
const DefaultPollInterval = 3 * time.Second

// DefaultCloseAttemptDelay is the shortest wait between this validator's
// own evidence submission and its first close_round attempt for that
// (provider, round, dimension). With rounds of the default length it has
// long elapsed by the time the round ends; it matters for short rounds.
const DefaultCloseAttemptDelay = 30 * time.Second

// DefaultCloseTurnBlocks and DefaultMaxCloseAttempts order and bound
// close_round attempts. Every failed call costs the validator its fee, so
// the validators that submitted evidence take turns, this many finalized
// blocks apart (about 30s at a ~3s block time, enough for the previous
// turn's call to be included and finalized), and each one reads the chain
// first: nobody calls for a round that is already closed or that has no
// quorum.
const (
	DefaultCloseTurnBlocks  uint64 = 10
	DefaultMaxCloseAttempts        = 5
)

// DefaultUnscoredRetryInterval bounds how often this validator re-attempts
// a challenge that came back Unscored (see ChallengeResult.Unscored --
// today, exclusively the Network dimension without a declared bandwidth
// figure to compare against). The missing input is the provider's next
// capability-bearing heartbeat reaching the dashboard; retrying faster
// than that cadence cannot possibly see it sooner, so this backs off
// instead of re-running a full MeasureBandwidth probe round (real mTLS
// traffic, several MiB each way) on every PollInterval tick for as long
// as the round stays open. 20s is a "nothing relevant changes faster than
// this" bound, not a precisely tuned value.
const DefaultUnscoredRetryInterval = 20 * time.Second

// LoopConfig configures Run. Chain and Registrar are required; the rest
// have documented defaults applied by NewLoopConfig / Run when zero.
type LoopConfig struct {
	Chain      *blockchainbridge.RPCClient
	Registrar  *blockchainbridge.Registrar
	Challenger *ChallengeClient

	RoundLength         RoundLength
	TargetCommitteeSize uint32
	// MinQuorum is the number of submissions close_round needs; a round with
	// fewer is not called.
	MinQuorum    uint32
	PollInterval time.Duration

	CloseAttemptDelay     time.Duration
	MaxCloseAttempts      int
	UnscoredRetryInterval time.Duration

	Logger *slog.Logger
}

func (cfg *LoopConfig) applyDefaults() {
	if cfg.TargetCommitteeSize == 0 {
		cfg.TargetCommitteeSize = blockchainbridge.NetworkValidatorTargetCommitteeSize
	}
	if cfg.MinQuorum == 0 {
		cfg.MinQuorum = blockchainbridge.NetworkValidatorMinQuorum
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.CloseAttemptDelay == 0 {
		cfg.CloseAttemptDelay = DefaultCloseAttemptDelay
	}
	if cfg.MaxCloseAttempts == 0 {
		cfg.MaxCloseAttempts = DefaultMaxCloseAttempts
	}
	if cfg.UnscoredRetryInterval == 0 {
		cfg.UnscoredRetryInterval = DefaultUnscoredRetryInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
}

// pendingClose tracks one (provider, round, dimension) this process has
// evidenced and may still have to close.
type pendingClose struct {
	evidencedAt time.Time
	// nextBlock is the finalized block before which there is nothing to
	// do: this validator's next turn to call close_round.
	nextBlock uint64
	attempts  int
}

// Run polls the finalized head on cfg.PollInterval until ctx is
// cancelled, driving the full ADR-013 §4 challenge loop each tick:
// derive the current round, enumerate registered providers, compute this
// validator's local assignment for each (no chain call needed beyond the
// active-validator-set read), challenge and submit evidence for anything
// newly assigned, and periodically attempt to close rounds this process
// itself evidenced -- each attempt gated on that round having ended, the
// condition pallet-network-validator now enforces on-chain (ADR-047 §1,
// issue #240; see attemptPendingCloses). Returns only on ctx cancellation
// (with ctx.Err()) or a setup-level failure; a single tick's transient
// error (an RPC hiccup, one unreachable Agent) is logged and the loop
// continues -- one bad tick must not stop the daemon, matching this whole
// feature's "auditable, self-healing" design (see the package doc comment
// and CloseRound's).
func Run(ctx context.Context, cfg LoopConfig) error {
	if cfg.Chain == nil || cfg.Registrar == nil || cfg.Challenger == nil {
		return errors.New("networkvalidator.Run requires Chain, Registrar, and Challenger")
	}
	cfg.applyDefaults()

	self := cfg.Registrar.Account()
	// done is intentionally in-memory only and never persisted: a process
	// restart re-attempting evidence it already submitted just fails
	// harmlessly on-chain via submit_evidence's own DuplicateSubmission
	// check (see the pallet source) -- the same accepted, self-healing
	// gap slice 3's in-memory-only allowlist tracking already established
	// for this feature, not a new corner cut here.
	done := make(map[roundKey]bool)
	pending := make(map[roundKey]*pendingClose)
	// lastUnscored tracks, per key, the last time a challenge for it came
	// back Unscored -- same in-memory-only, never-persisted lifetime as
	// done/pending (see their comment above): a process restart just
	// means one extra unbacked-off attempt, not a correctness problem.
	lastUnscored := make(map[roundKey]time.Time)
	// lastLive is the last good Verified-or-Active set (RR8, see tick).
	lastLive := make(map[[32]byte]uint8)

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		if err := tick(ctx, cfg, self, done, pending, lastUnscored, lastLive); err != nil {
			cfg.Logger.Error("networkvalidator: tick failed", "error", err)
		}
	}
}

func tick(ctx context.Context, cfg LoopConfig, self [32]byte, done map[roundKey]bool, pending map[roundKey]*pendingClose, lastUnscored map[roundKey]time.Time, lastLive map[[32]byte]uint8) error {
	head, err := cfg.Chain.FinalizedHead(ctx)
	if err != nil {
		return err
	}
	header, err := cfg.Chain.HeaderAt(ctx, head)
	if err != nil {
		return err
	}
	blockNumber, err := header.BlockNumber()
	if err != nil {
		return err
	}
	round := cfg.RoundLength.Round(blockNumber)

	// ADR-047 Amendment 3: the round's candidates are those of its first
	// block, not the set as it is now.
	candidates, err := cfg.Chain.CommitteeCandidatesAt(ctx, head, round)
	if err != nil {
		return err
	}
	// ADR-047 §2 (owner review, PR #308): the round's committee seed,
	// read at the same finalized head. An ABSENT seed (nil) is the
	// chain's own pre-§2 fallback for unseeded rounds; an RPC FAILURE is
	// an unknown seed, not an absent one -- fail the tick (the loop
	// retries) rather than compute assignments against a committee the
	// chain will not honor.
	roundSeed, err := cfg.Chain.RoundSeedAt(ctx, head, round)
	if err != nil {
		return err
	}
	providers, skippedKeys, err := cfg.Chain.FinalizedProviderAccountsCounted(ctx)
	if err != nil {
		return err
	}
	if skippedKeys > 0 {
		cfg.Logger.Warn("networkvalidator: skipped provider keys that do not decode", "skipped", skippedKeys)
	}

	// The live set (Verified or Active) says which providers may have their
	// endpoint read from a signed record and which are attempted at all: a
	// registered provider that is neither Verified nor Active is not attempted
	// (SourceNotLive). RR8: a failed read keeps the last good set, so a single
	// failed RPC does not refuse every provider for a tick. Before any good read
	// the set is empty, and nothing is attempted.
	live, _, err := cfg.Chain.FinalizedLiveProviders(ctx)
	if err != nil {
		cfg.Logger.Warn("networkvalidator: could not read live providers; keeping the last good set", "error", err, "live_providers", len(lastLive))
	}
	live = keepLiveSet(lastLive, live, err)

	// A validator that asked to leave, or was removed, is still a candidate of
	// the rounds in flight. Agents admit the active set only and refuse it, and
	// a refused challenge is a score of zero: the validator's leaving, not the
	// provider's failure. So it challenges nobody any more.
	active, err := cfg.Chain.ActiveNetworkValidators(ctx, head)
	if err != nil {
		return err
	}
	var assignments []roundKey
	if slices.Contains(active, self) {
		assignments = AssignedWork(self, providers, round, candidates, cfg.TargetCommitteeSize, roundSeed, done)
	}
	for _, key := range assignments {
		challengeAndSubmit(ctx, cfg, self, key, live, done, pending, lastUnscored)
	}

	attemptPendingCloses(ctx, cfg, self, pending, blockNumber)
	return nil
}

// keepLiveSet is the RR8 rule for the live set: a good read replaces the kept set,
// and a failed read leaves it. It returns the set to use this tick.
func keepLiveSet(kept map[[32]byte]uint8, live map[[32]byte]uint8, readErr error) map[[32]byte]uint8 {
	if readErr != nil {
		return kept
	}
	clear(kept)
	maps.Copy(kept, live)
	return kept
}

func challengeAndSubmit(ctx context.Context, cfg LoopConfig, self [32]byte, key roundKey, live map[[32]byte]uint8, done map[roundKey]bool, pending map[roundKey]*pendingClose, lastUnscored map[roundKey]time.Time) {
	providerID := providerIDHex(key.provider)
	logger := cfg.Logger.With("provider_id", providerID, "round", key.round, "dimension", key.dimension.String())

	// Only ever populated by this same function's Unscored branch below,
	// so a hit here means the last attempt for this exact key came back
	// Unscored -- back off rather than re-running a full challenge (for
	// Network, a real multi-MiB probe round) before the backoff window
	// has passed. Not marked done, so this key keeps being reassigned by
	// AssignedWork every tick; this check is what keeps that from turning
	// into unbounded, unbacked-off retries (see DefaultUnscoredRetryInterval).
	if last, ok := lastUnscored[key]; ok && time.Since(last) < cfg.UnscoredRetryInterval {
		return
	}

	logger.Info("networkvalidator: assigned, challenging")

	// ADR-015: the Network dimension's evidence changes from a generic
	// SolveChallenge liveness/correctness check to a real MeasureBandwidth
	// throughput probe -- run instead of, not in addition to,
	// Challenge()'s SolveChallenge call. Every other dimension is
	// unchanged.
	var result ChallengeResult
	var err error
	if key.dimension == blockchainbridge.DimensionNetwork {
		_, registered := live[key.provider]
		result, err = cfg.Challenger.MeasureBandwidthAccount(ctx, key.provider, registered)
	} else {
		_, registered := live[key.provider]
		result, err = cfg.Challenger.ChallengeAccount(ctx, key.provider, registered, key.dimension)
	}
	if err != nil {
		// Discovery/setup could not even be attempted (e.g. dashboard
		// unreachable) -- do not mark done, so a later tick this same
		// round can retry.
		logger.Warn("networkvalidator: could not attempt challenge, will retry next tick", "error", err)
		return
	}
	if result.Unscored {
		// Judged nothing, so submit nothing. Writing either verdict would
		// put a claim into consensus state that no measurement supports
		// (see ChallengeResult.Unscored). Not marked done, so a later
		// tick retries once the missing input -- currently only the
		// provider's declared capacity, which arrives with its next
		// heartbeat -- is available. lastUnscored is what bounds "a later
		// tick" to no sooner than UnscoredRetryInterval, above.
		lastUnscored[key] = time.Now()
		logger.Warn("networkvalidator: challenge unscored, submitting nothing", "reason", result.Reason)
		return
	}
	logger.Info("networkvalidator: challenge scored", "score_bps", result.ScoreBps, "reason", result.Reason)

	// The exit may have taken effect while the challenge ran (see tick). Read
	// again after it, so a refusal by the Agent is never submitted as a score.
	active, err := cfg.Chain.LatestActiveNetworkValidators(ctx)
	if err != nil {
		logger.Warn("networkvalidator: could not read the active set, submitting nothing yet", "error", err)
		return
	}
	if !slices.Contains(active, self) {
		logger.Info("networkvalidator: no longer in the active set, submitting nothing")
		return
	}

	if err := cfg.Registrar.SubmitEvidence(ctx, key.provider, key.round, key.dimension, result.ScoreBps, result.SampleCount, result.PayloadHash); err != nil {
		// An RPC-level failure (network, nonce, unsupported runtime
		// version) -- distinct from a dispatch-level rejection, which
		// this call cannot observe (see SubmitDirect/CloseRound doc
		// comments). Do not mark done: retry next tick.
		logger.Error("networkvalidator: submit_evidence RPC failed, will retry next tick", "error", err)
		return
	}
	logger.Info("networkvalidator: evidence submitted")
	done[key] = true
	pending[key] = &pendingClose{evidencedAt: time.Now()}
}

// attemptPendingCloses closes the rounds this process has evidenced, when
// it is its turn to. ADR-047 §1 (issue #240) made the pallet reject a
// close_round for a round that has not ended, so nothing happens before
// `current_round() > round`, computed here with the same RoundLength the
// chain's constant came from (see ResolveRoundLength).
//
// A close_round that fails is still paid for, and its dispatch outcome is
// not visible over RPC, so the chain's state is read before each call: a
// closed round is dropped, a round below quorum is not called (and is
// dropped once no more evidence can arrive), and the submitters take turns
// (see closeTurn). A later turn only calls if the earlier ones did not
// close the round, for example because that validator is offline.
func attemptPendingCloses(ctx context.Context, cfg LoopConfig, self [32]byte, pending map[roundKey]*pendingClose, blockNumber uint64) {
	currentRound := cfg.RoundLength.Round(blockNumber)
	for key, state := range pending {
		if currentRound <= key.round {
			// The round is still running: the pallet rejects closes of
			// unfinished rounds (RoundNotEnded).
			continue
		}
		logger := cfg.Logger.With("provider_id", providerIDHex(key.provider), "round", key.round, "dimension", key.dimension.String())
		if currentRound-key.round > blockchainbridge.NetworkValidatorCloseWindowRounds {
			logger.Info("networkvalidator: the closing window of this round has passed", "attempts", state.attempts)
			delete(pending, key)
			continue
		}
		if time.Since(state.evidencedAt) < cfg.CloseAttemptDelay || blockNumber < state.nextBlock {
			continue
		}
		_, closed, err := cfg.Chain.FinalizedRoundResult(ctx, key.provider, key.round, key.dimension)
		if err != nil {
			logger.Warn("networkvalidator: could not read the round's result, will retry next tick", "error", err)
			continue
		}
		if closed {
			delete(pending, key)
			continue
		}
		submissions, err := cfg.Chain.FinalizedEvidence(ctx, key.provider, key.round, key.dimension)
		if err != nil {
			logger.Warn("networkvalidator: could not read the round's evidence, will retry next tick", "error", err)
			continue
		}
		if uint32(len(submissions)) < cfg.MinQuorum {
			// submit_evidence still admits this round during the one
			// after it; past that, quorum cannot be reached.
			if currentRound-key.round > 1 {
				logger.Info("networkvalidator: round ended without quorum, not closing it", "submissions", len(submissions))
				delete(pending, key)
			}
			continue
		}

		step := closeStepBlocks(cfg.RoundLength, cfg.TargetCommitteeSize)
		roundEnd := (key.round + 1) * cfg.RoundLength.blocks()
		if slot := roundEnd + closeTurn(key, self, submissions)*step; blockNumber < slot {
			state.nextBlock = slot
			continue
		}
		err = cfg.Registrar.CloseRound(ctx, key.provider, key.round, key.dimension)
		state.attempts++
		// After a call, every other submitter gets a turn before this
		// validator tries again.
		state.nextBlock = blockNumber + uint64(len(submissions))*step
		if err != nil {
			logger.Info("networkvalidator: close_round was not accepted at the RPC level", "attempt", state.attempts, "error", err)
		} else {
			logger.Info("networkvalidator: close_round submitted (its dispatch outcome is not visible via RPC)", "attempt", state.attempts)
		}
		if state.attempts >= cfg.MaxCloseAttempts {
			logger.Info("networkvalidator: giving up on close_round for this round after bounded retries", "attempts", state.attempts)
			delete(pending, key)
		}
	}
}

// closeTurn is this validator's place among the submitters of one round,
// from 0. The order is a hash of the round's key and each validator, so
// every daemon derives the same order from the same chain state, and the
// first turn (the only one that normally pays the call) rotates between
// validators. A validator whose own submission is not on chain comes last.
func closeTurn(key roundKey, self [32]byte, submissions []blockchainbridge.Submission) uint64 {
	rank := func(validator [32]byte) []byte {
		input := append([]byte{}, key.provider[:]...)
		input = binary.LittleEndian.AppendUint64(input, key.round)
		input = append(input, byte(key.dimension))
		input = append(input, validator[:]...)
		digest := sha256.Sum256(input)
		return digest[:]
	}
	own := rank(self)
	turn := uint64(0)
	submitted := false
	for _, submission := range submissions {
		if submission.Validator == self {
			submitted = true
			continue
		}
		if bytes.Compare(rank(submission.Validator), own) < 0 {
			turn++
		}
	}
	if !submitted {
		return uint64(len(submissions))
	}
	return turn
}

// closeStepBlocks is the distance between two turns:
// DefaultCloseTurnBlocks, shortened on short rounds so that a whole
// committee's turns still fit in half a round.
func closeStepBlocks(length RoundLength, committeeSize uint32) uint64 {
	step := length.blocks() / (2 * uint64(max(committeeSize, 1)))
	return min(max(step, 1), DefaultCloseTurnBlocks)
}

// providerIDHex derives the sha256-hex provider_id string from a raw
// on-chain AccountId, matching internal/providerjoin/service.go's
// derivation exactly (providerDigest := sha256.Sum256(challenge.PublicKey);
// ProviderID: hex.EncodeToString(providerDigest[:])) -- this codebase's
// AccountId *is* the raw Ed25519 public key (see e.g.
// blockchainbridge.Registrar.account), so hashing the account bytes
// directly reproduces the same identifier providerjoin computed from the
// same public key at join time.
func providerIDHex(account [32]byte) string {
	digest := sha256.Sum256(account[:])
	return hex.EncodeToString(digest[:])
}
