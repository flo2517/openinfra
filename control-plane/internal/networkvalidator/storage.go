package networkvalidator

// The validator's side of the storage challenge of ADR-080, inside the loop:
// in a challenge window of a node with a commitment, the blob challenge takes
// the place of the synthetic Storage one.

import (
	"context"
	"crypto/ed25519"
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

// StorageChallenger holds the blob challenges under way. It is nil unless the
// operator turned the challenge on.
type StorageChallenger struct {
	Validator *storagevalidator.Validator

	rounds map[storageRound]*storageExpected
}

type storageRound struct {
	node  [32]byte
	round uint64
}

type storageExpected struct {
	// committee is the round's seats for the node.
	committee [][32]byte
	// outcome is set once the validator settled the node.
	outcome *storagevalidator.Outcome
}

// NewStorageChallenger wraps a validator whose listener the caller serves.
func NewStorageChallenger(v *storagevalidator.Validator) *StorageChallenger {
	return &StorageChallenger{Validator: v, rounds: map[storageRound]*storageExpected{}}
}

// claim reports whether the blob challenge answers for this Storage
// assignment, in which case the synthetic one is not run. head is a finalized
// block of the round, blockNumber its number.
func (s *StorageChallenger) claim(ctx context.Context, cfg LoopConfig, head string, blockNumber uint64, key roundKey, committee func() [][32]byte) (bool, error) {
	id := storageRound{key.provider, key.round}
	if _, held := s.rounds[id]; held {
		return true, nil
	}
	window := key.round / storagechallenge.WindowRounds
	seed, err := cfg.Chain.RoundSeedAt(ctx, head, window*storagechallenge.WindowRounds)
	if err != nil {
		return false, err
	}
	if seed == nil || !storagechallenge.Drawn(key.provider, window, *seed) {
		return false, nil
	}
	commitments, err := cfg.Chain.StorageCommitmentsAt(ctx, head, key.provider, window)
	if err != nil {
		return false, err
	}
	if len(commitments) == 0 {
		return false, nil
	}
	// Too late to expect the node: nothing is submitted for the round.
	if blockNumber-key.round*cfg.RoundLength.blocks() >= openedWithin {
		return true, nil
	}
	roundSeed, err := cfg.Chain.RoundSeedAt(ctx, head, key.round)
	if err != nil {
		return false, err
	}
	if roundSeed == nil {
		return false, errors.New("networkvalidator: the round has no seed")
	}
	nodeKey, err := cfg.Chain.CurrentKeyAt(ctx, head, key.provider)
	if err != nil {
		return false, err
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
		return false, err
	}
	s.rounds[id] = &storageExpected{committee: committee()}
	cfg.Logger.Info("networkvalidator: storage challenge expected", "provider_id", providerIDHex(key.provider),
		"round", key.round, "commitments", len(commitments))
	return true, nil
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
