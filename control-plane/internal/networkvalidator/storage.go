package networkvalidator

// The validator's side of the storage challenge of ADR-080, inside the loop:
// in a challenge window of a node with a commitment, the blob challenge takes
// the place of the synthetic Storage one.

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/storagevalidator"
	"github.com/openinfra/network/pkg/storagechallenge"
)

// openedWithin is how many blocks after a round's first one the validator may
// still start to expect a node: a node dials when the round starts, so one
// first seen later would be scored for a validator's lateness.
const openedWithin = 5

// readTries is how many ticks a round's challenge is read again after a
// failure. Past them nothing is submitted for the round.
const readTries = 5

// The day records past their retention are removed by the validators, which
// share them out; one a week late is anyone's (nobody is paid for it).
const (
	// dayRounds is the runtime's DAY_ROUNDS.
	dayRounds       = storagechallenge.DayRounds
	removalsPerPass = 16
	dayPagesPerPass = 16
)

// StorageChallenger holds the blob challenges under way. It is nil unless the
// operator turned the challenge on.
type StorageChallenger struct {
	Validator *storagevalidator.Validator

	// rounds keeps what was decided for each node and round, so that the
	// chain is read once and no node is expected twice.
	rounds map[storageRound]*storageExpected
	failed map[storageRound]int
	// first is the first finalized block the loop saw. A round already
	// running then may have been settled before a restart.
	first uint64
	// sweptRound is the last round day records were looked at in, sweptDay one
	// plus the last day they were all looked at, and sweepAfter where the look
	// at them goes on.
	sweptRound uint64
	sweptDay   uint64
	sweepAfter string
}

type storageRound struct {
	node  [32]byte
	round uint64
}

type storageExpected struct {
	// synthetic says the blob challenge does not answer for the round.
	synthetic bool
	// committee is the round's seats for the node.
	committee [][32]byte
	// outcome is set once the validator settled the node.
	outcome *storagevalidator.Outcome
}

// NewStorageChallenger wraps a validator whose listener the caller serves.
func NewStorageChallenger(v *storagevalidator.Validator) *StorageChallenger {
	return &StorageChallenger{Validator: v, rounds: map[storageRound]*storageExpected{},
		failed: map[storageRound]int{}}
}

// observe takes the finalized block of a tick.
func (s *StorageChallenger) observe(blockNumber uint64) {
	if s.first == 0 {
		s.first = blockNumber
	}
}

// claim reports whether the blob challenge answers for this Storage
// assignment, in which case the synthetic one is not run. head is a finalized
// block of the round, blockNumber its number.
func (s *StorageChallenger) claim(ctx context.Context, cfg LoopConfig, head string, blockNumber uint64, key roundKey, committee func() [][32]byte) (bool, error) {
	id := storageRound{key.provider, key.round}
	if held, ok := s.rounds[id]; ok {
		return !held.synthetic, nil
	}
	decided, err := s.decide(ctx, cfg, head, blockNumber, key, committee)
	if err != nil {
		if s.failed[id]++; s.failed[id] < readTries {
			return false, err
		}
		cfg.Logger.Warn("networkvalidator: the storage challenge could not be read; nothing submitted for the round",
			"provider_id", providerIDHex(key.provider), "round", key.round, "error", err)
		decided = &storageExpected{}
	}
	delete(s.failed, id)
	s.rounds[id] = decided
	return !decided.synthetic, nil
}

// decide reads what one round asks of this validator for one node. A record
// with no committee has nothing to submit.
func (s *StorageChallenger) decide(ctx context.Context, cfg LoopConfig, head string, blockNumber uint64, key roundKey, committee func() [][32]byte) (*storageExpected, error) {
	synthetic := &storageExpected{synthetic: true}
	window := key.round / storagechallenge.WindowRounds
	seed, err := cfg.Chain.RoundSeedAt(ctx, head, window*storagechallenge.WindowRounds)
	if err != nil {
		return nil, err
	}
	if seed == nil || !storagechallenge.Drawn(key.provider, window, *seed) {
		return synthetic, nil
	}
	commitments, err := cfg.Chain.StorageCommitmentsAt(ctx, head, key.provider, window)
	if err != nil {
		return nil, err
	}
	if len(commitments) == 0 {
		return synthetic, nil
	}
	// Too late to expect the node: nothing is submitted for the round.
	start := key.round * cfg.RoundLength.blocks()
	if blockNumber-start >= openedWithin || start <= s.first {
		return &storageExpected{}, nil
	}
	// Nodes check signatures against the account's current key.
	current, err := cfg.Chain.CurrentKeyAt(ctx, head, s.Validator.Account())
	if err != nil {
		return nil, err
	}
	if current != s.Validator.PublicKey() {
		cfg.Logger.Warn("networkvalidator: this account's key was rotated: restart with the current key; no storage challenge is made",
			"provider_id", providerIDHex(key.provider), "round", key.round)
		return &storageExpected{}, nil
	}
	roundSeed, err := cfg.Chain.RoundSeedAt(ctx, head, key.round)
	if err != nil {
		return nil, err
	}
	if roundSeed == nil {
		return nil, errors.New("networkvalidator: the round has no seed")
	}
	nodeKey, err := cfg.Chain.CurrentKeyAt(ctx, head, key.provider)
	if err != nil {
		return nil, err
	}
	assignment := storagevalidator.Assignment{
		Round: key.round, Seed: *roundSeed, Node: key.provider,
		NodeKey: ed25519.PublicKey(nodeKey[:]), Opened: time.Now(),
	}
	for _, c := range commitments {
		assignment.Commitments = append(assignment.Commitments, storagevalidator.Commitment{
			Tenant:     c.Tenant,
			Commitment: storagechallenge.Commitment{Root: c.RootHash, Leaves: c.LeafCount},
		})
	}
	if err := s.Validator.Expect(assignment); err != nil {
		return nil, err
	}
	cfg.Logger.Info("networkvalidator: storage challenge expected", "provider_id", providerIDHex(key.provider),
		"round", key.round, "commitments", len(commitments))
	return &storageExpected{committee: committee()}, nil
}

// settle takes what the validator settled and submits it. An outcome stays
// until its evidence is submitted, or its round can no longer be closed.
func (s *StorageChallenger) settle(ctx context.Context, cfg LoopConfig, self [32]byte, round uint64, done map[roundKey]bool, pending map[roundKey]*pendingClose) {
	outcomes, err := s.Validator.Settle()
	if err != nil {
		cfg.Logger.Warn("networkvalidator: storage challenges", "error", err)
	}
	for _, outcome := range outcomes {
		id := storageRound{outcome.Node, outcome.Round}
		if expected, held := s.rounds[id]; held {
			expected.outcome = &outcome
		}
	}
	for id := range s.failed {
		if round > id.round {
			delete(s.failed, id)
		}
	}
	for id, expected := range s.rounds {
		if round > id.round+blockchainbridge.NetworkValidatorCloseWindowRounds {
			delete(s.rounds, id)
			continue
		}
		outcome := expected.outcome
		key := roundKey{provider: id.node, round: id.round, dimension: blockchainbridge.DimensionStorage}
		if outcome == nil || done[key] {
			continue
		}
		logger := cfg.Logger.With("provider_id", providerIDHex(id.node), "round", id.round)
		if outcome.Abstain {
			logger.Warn("networkvalidator: the storage listener was full; nothing submitted", "reason", outcome.Reason)
			done[key] = true
			continue
		}
		active, err := cfg.Chain.LatestActiveNetworkValidators(ctx)
		if err != nil || !slices.Contains(active, self) {
			continue
		}
		if err := cfg.Registrar.SubmitEvidence(ctx, id.node, id.round, key.dimension, outcome.ScoreBps, outcome.Samples, outcome.PayloadHash); err != nil {
			logger.Error("networkvalidator: submit_evidence RPC failed, will retry next tick", "error", err)
			continue
		}
		logger.Info("networkvalidator: storage evidence submitted", "score_bps", outcome.ScoreBps,
			"samples", outcome.Samples, "reason", outcome.Reason, "payload_hash", hex.EncodeToString(outcome.PayloadHash[:]))
		done[key] = true
		pending[key] = &pendingClose{evidencedAt: time.Now(), committee: expected.committee}
	}
}

// sweep removes this validator's share of the day records past their
// retention, a few each round, reading the records a page at a time.
func (s *StorageChallenger) sweep(ctx context.Context, cfg LoopConfig, head string, self [32]byte, active [][32]byte, round uint64) {
	today := round / dayRounds
	seat := slices.Index(active, self)
	if seat < 0 || round == s.sweptRound || s.sweptDay == today+1 {
		return
	}
	s.sweptRound = round
	retention, err := cfg.Chain.IntegerConstant(ctx, "BucketStorage", "RetentionDays")
	if err != nil || today <= retention {
		if err != nil {
			cfg.Logger.Warn("networkvalidator: could not read the retention of storage days", "error", err)
		}
		return
	}
	removed := 0
	for range dayPagesPerPass {
		days, next, err := cfg.Chain.StorageDaysPageAt(ctx, head, s.sweepAfter)
		if err != nil {
			cfg.Logger.Warn("networkvalidator: could not list storage days", "error", err)
			return
		}
		for _, record := range daysToRemove(days, today-retention, today, seat, len(active)) {
			// The rest of this page is for the next round.
			if removed == removalsPerPass {
				return
			}
			if err := cfg.Registrar.RemoveStorageDay(ctx, record); err != nil {
				cfg.Logger.Warn("networkvalidator: remove_day", "provider_id", providerIDHex(record.Node), "day", record.Day, "error", err)
				return
			}
			removed++
		}
		s.sweepAfter = next
		if next == "" {
			s.sweptDay = today + 1
			return
		}
	}
}

// daysToRemove are the records before firstKept that fall to the validator in
// seat of seats today. Each record falls to one validator, and to the next one
// the day after, so that one that is away only delays it.
func daysToRemove(days []blockchainbridge.StorageDay, firstKept, today uint64, seat, seats int) []blockchainbridge.StorageDay {
	var mine []blockchainbridge.StorageDay
	for _, record := range days {
		share := (binary.LittleEndian.Uint64(record.Node[:8]) + record.Day + today) % uint64(seats)
		if record.Day < firstKept && share == uint64(seat) {
			mine = append(mine, record)
		}
	}
	return mine
}
