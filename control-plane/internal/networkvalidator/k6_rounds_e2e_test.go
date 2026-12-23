package networkvalidator

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// K6 part 2 (suite 89): the on-chain half of the K6 row. TestK6Snapshot writes the
// provider's reputation vector, reward points and each round's submissions and
// result (finalized state) to E2E_K6_OUT; TestK6Assert compares a "before" and an
// "after" snapshot. Both are skipped unless the suite sets E2E_CHAIN_RPC and
// E2E_K6_PROVIDER. Rewards accrue per settled lease (pallet-rewards
// ProcessedLeases): with no lease they stay at 0, and the assertion reports that.

type k6Round struct {
	Round       uint64 `json:"round"`
	Dimension   int    `json:"dimension"`
	Submissions int    `json:"submissions"`
	Closed      bool   `json:"closed"`
	ScoreBps    uint16 `json:"score_bps"`
}

type k6Snapshot struct {
	Head       string          `json:"head"`
	Reputation json.RawMessage `json:"reputation"`
	HasRep     bool            `json:"has_reputation"`
	RewardPts  uint64          `json:"reward_points"`
	Rounds     []k6Round       `json:"rounds"`
}

var k6Dimensions = []blockchainbridge.ScoreDimension{
	blockchainbridge.DimensionCompute,
	blockchainbridge.DimensionStorage,
	blockchainbridge.DimensionNetwork,
	blockchainbridge.DimensionAvailability,
	blockchainbridge.DimensionReliability,
}

func k6Setup(t *testing.T) (*blockchainbridge.RPCClient, [32]byte, context.Context) {
	t.Helper()
	chainRPC := os.Getenv("E2E_CHAIN_RPC")
	providerHex := os.Getenv("E2E_K6_PROVIDER")
	if chainRPC == "" || providerHex == "" {
		t.Skip("the K6 suite sets E2E_CHAIN_RPC and E2E_K6_PROVIDER")
	}
	raw, err := hex.DecodeString(providerHex)
	if err != nil || len(raw) != 32 {
		t.Fatalf("E2E_K6_PROVIDER must be 32 bytes of hex")
	}
	var provider [32]byte
	copy(provider[:], raw)
	client, err := blockchainbridge.NewRPCClient(chainRPC, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	return client, provider, ctx
}

// TestK6Snapshot writes one snapshot of finalized state. E2E_K6_ROUND_FROM and
// E2E_K6_ROUND_TO bound the rounds read (the suite computes them from the head).
func TestK6Snapshot(t *testing.T) {
	client, provider, ctx := k6Setup(t)
	out := os.Getenv("E2E_K6_OUT")
	if out == "" {
		t.Skip("E2E_K6_OUT is not set")
	}
	from, _ := strconv.ParseUint(os.Getenv("E2E_K6_ROUND_FROM"), 10, 64)
	to, _ := strconv.ParseUint(os.Getenv("E2E_K6_ROUND_TO"), 10, 64)

	head, err := client.FinalizedHead(ctx)
	if err != nil {
		t.Fatalf("finalized head: %v", err)
	}
	snap := k6Snapshot{Head: head}
	vector, found, err := client.LatestReputationVector(ctx, provider)
	if err != nil {
		t.Fatalf("reputation vector (finalized): %v", err)
	}
	snap.HasRep = found
	if found {
		if snap.Reputation, err = json.Marshal(vector); err != nil {
			t.Fatal(err)
		}
	}
	points, err := client.ProviderRewardPoints(ctx, provider, head)
	if err != nil {
		t.Fatalf("reward points (finalized): %v", err)
	}
	snap.RewardPts = points
	for round := from; round <= to; round++ {
		for index, dimension := range k6Dimensions {
			submissions, err := client.FinalizedEvidence(ctx, provider, round, dimension)
			if err != nil {
				t.Fatalf("evidence round %d dimension %d: %v", round, index, err)
			}
			result, closed, err := client.FinalizedRoundResult(ctx, provider, round, dimension)
			if err != nil {
				t.Fatalf("round result round %d dimension %d: %v", round, index, err)
			}
			// The pallet removes a round's raw submissions when it closes (its own
			// Evidence entry is gone then), so a closed round's count is the one the
			// round result keeps: the submissions that were counted at the close.
			count := len(submissions)
			if closed {
				count = int(result.Submissions)
			}
			if count > 0 || closed {
				snap.Rounds = append(snap.Rounds, k6Round{Round: round, Dimension: index, Submissions: count, Closed: closed, ScoreBps: result.ScoreBps})
			}
		}
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot at head %s: reputation found=%v, reward points=%d, %d round entries", head, found, points, len(snap.Rounds))
}

// k6MaxReputation mirrors the runtime's MaxReputation: set_dimension_score stores
// score_bps * MaxReputation / 10_000.
const k6MaxReputation = 1_000

// k6DefaultReputation is what the chain reads for a provider with no vector yet.
const k6DefaultReputation = 500

// k6Check returns what is missing for a provider to have moved to the wanted score,
// empty when it holds. In every dimension the latest round closed with at least
// MinQuorum submissions has that score (a full pass, or 0 for a provider that
// publishes no address), and the reputation vector moved to it.
func k6Check(before, after k6Snapshot, score uint16) []string {
	var missing []string
	want := uint32(score) * k6MaxReputation / 10_000
	latest := map[int]k6Round{}
	for _, round := range after.Rounds {
		if !round.Closed || round.Submissions < int(blockchainbridge.NetworkValidatorMinQuorum) {
			continue
		}
		if held, ok := latest[round.Dimension]; !ok || round.Round > held.Round {
			latest[round.Dimension] = round
		}
	}
	for index, dimension := range k6Dimensions {
		round, ok := latest[index]
		if !ok {
			missing = append(missing, fmt.Sprintf("step 3 FAIL: %s has no closed round with at least %d submissions", dimension, blockchainbridge.NetworkValidatorMinQuorum))
		} else if round.ScoreBps != score {
			missing = append(missing, fmt.Sprintf("step 3 FAIL: %s closed round %d with score %d, want %d", dimension, round.Round, round.ScoreBps, score))
		}
	}

	values := func(snap k6Snapshot) ([]uint32, error) {
		if !snap.HasRep {
			held := make([]uint32, len(k6Dimensions))
			for i := range held {
				held[i] = k6DefaultReputation
			}
			return held, nil
		}
		var vector blockchainbridge.ReputationVector
		if err := json.Unmarshal(snap.Reputation, &vector); err != nil {
			return nil, err
		}
		return []uint32{vector.Compute, vector.Storage, vector.Network, vector.Availability, vector.Reliability}, nil
	}
	was, errBefore := values(before)
	is, errAfter := values(after)
	if err := errors.Join(errBefore, errAfter); err != nil {
		return append(missing, "step 4 FAIL: unreadable reputation: "+err.Error())
	}
	for index, dimension := range k6Dimensions {
		if is[index] != want {
			missing = append(missing, fmt.Sprintf("step 4 FAIL: %s reputation is %d, want %d from the closed round", dimension, is[index], want))
		} else if was[index] == is[index] {
			missing = append(missing, fmt.Sprintf("step 4 FAIL: %s reputation was already %d before the run", dimension, was[index]))
		}
	}
	return missing
}

// TestK6Assert applies k6Check to E2E_K6_BEFORE and E2E_K6_AFTER (both written by
// TestK6Snapshot). Rewards are reported, not asserted: they need a settled lease.
func TestK6Assert(t *testing.T) {
	beforePath, afterPath := os.Getenv("E2E_K6_BEFORE"), os.Getenv("E2E_K6_AFTER")
	if beforePath == "" || afterPath == "" {
		t.Skip("E2E_K6_BEFORE and E2E_K6_AFTER are not set")
	}
	load := func(path string) k6Snapshot {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var snap k6Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		return snap
	}
	before, after := load(beforePath), load(afterPath)
	score, err := strconv.ParseUint(os.Getenv("E2E_K6_SCORE"), 10, 16)
	if err != nil {
		t.Fatalf("E2E_K6_SCORE: %v", err)
	}
	for _, round := range after.Rounds {
		t.Logf("round %d %s: closed=%v submissions=%d score_bps=%d", round.Round, k6Dimensions[round.Dimension], round.Closed, round.Submissions, round.ScoreBps)
	}
	t.Logf("reputation before (found=%v): %s", before.HasRep, before.Reputation)
	t.Logf("reputation after  (found=%v): %s", after.HasRep, after.Reputation)
	t.Logf("rewards: points %d -> %d (not asserted: they need a settled lease)", before.RewardPts, after.RewardPts)
	for _, problem := range k6Check(before, after, uint16(score)) {
		t.Error(problem)
	}
}

// TestK6CheckRefusesWhatDoesNotProveTheRow runs in CI: the check itself must not pass
// on an Agent that failed its challenges, a thin round, or a reputation that did not move.
func TestK6CheckRefusesWhatDoesNotProveTheRow(t *testing.T) {
	vector := func(value uint32) json.RawMessage {
		raw, err := json.Marshal(blockchainbridge.ReputationVector{Compute: value, Storage: value, Network: value, Availability: value, Reliability: value, Global: value})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := func() (k6Snapshot, k6Snapshot) {
		after := k6Snapshot{HasRep: true, Reputation: vector(k6MaxReputation)}
		for index := range k6Dimensions {
			after.Rounds = append(after.Rounds, k6Round{Round: 7, Dimension: index, Submissions: 3, Closed: true, ScoreBps: passingScoreBps})
		}
		return k6Snapshot{}, after
	}
	cases := []struct {
		name   string
		change func(before, after *k6Snapshot)
		holds  bool
	}{
		{"three full passes in every dimension", func(_, _ *k6Snapshot) {}, true},
		{"an earlier failed round, then a full pass", func(_, after *k6Snapshot) {
			after.Rounds = append(after.Rounds, k6Round{Round: 6, Submissions: 3, Closed: true})
		}, true},
		{"the Agent failed every challenge", func(_, after *k6Snapshot) {
			for i := range after.Rounds {
				after.Rounds[i].ScoreBps = 0
			}
			after.Reputation = vector(0)
		}, false},
		{"two submissions", func(_, after *k6Snapshot) { after.Rounds[2].Submissions = 2 }, false},
		{"a round still open", func(_, after *k6Snapshot) { after.Rounds[4].Closed = false }, false},
		{"no reputation written", func(_, after *k6Snapshot) { after.HasRep, after.Reputation = false, nil }, false},
		{"the default reputation", func(_, after *k6Snapshot) { after.Reputation = vector(500) }, false},
		{"reputation unchanged", func(before, _ *k6Snapshot) { before.HasRep, before.Reputation = true, vector(k6MaxReputation) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before, after := good()
			tc.change(&before, &after)
			if missing := k6Check(before, after, passingScoreBps); (len(missing) == 0) != tc.holds {
				t.Fatalf("holds = %v, want %v: %v", len(missing) == 0, tc.holds, missing)
			}
		})
	}

	// The other direction, for a provider that publishes no address.
	down := k6Snapshot{HasRep: true, Reputation: vector(0)}
	for index := range k6Dimensions {
		down.Rounds = append(down.Rounds, k6Round{Round: 9, Dimension: index, Submissions: 3, Closed: true})
	}
	_, up := good()
	if missing := k6Check(k6Snapshot{}, down, failingScoreBps); len(missing) != 0 {
		t.Errorf("a provider marked down from the default: %v", missing)
	}
	if len(k6Check(k6Snapshot{}, up, failingScoreBps)) == 0 {
		t.Error("a full pass must not read as marked down")
	}
	if missing := k6Check(down, up, passingScoreBps); len(missing) != 0 {
		t.Errorf("a score that comes back: %v", missing)
	}
}
