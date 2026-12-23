package networkvalidator

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// K6 part 2 (suite 96): the on-chain half of the K6 row. TestK6Snapshot writes the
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
				snap.Rounds = append(snap.Rounds, k6Round{Round: round, Dimension: index, Submissions: count, Closed: closed})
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

// TestK6Assert compares E2E_K6_BEFORE and E2E_K6_AFTER (both written by
// TestK6Snapshot). It passes when: a round closed with at least MinQuorum (3)
// submissions for this provider, and the reputation vector changed. Rewards are
// reported, not asserted: they need a settled lease.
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

	closedWithQuorum := false
	for _, round := range after.Rounds {
		if round.Closed && round.Submissions >= 3 {
			closedWithQuorum = true
			t.Logf("step 3 pass: round %d dimension %d closed with %d submissions", round.Round, round.Dimension, round.Submissions)
		}
	}
	if !closedWithQuorum {
		t.Errorf("step 3 FAIL: no round closed with at least 3 submissions for this provider")
	}

	if bytes.Equal(before.Reputation, after.Reputation) {
		t.Errorf("step 4 FAIL: the reputation vector did not change (before %s, after %s)", before.Reputation, after.Reputation)
	} else {
		t.Logf("step 4 pass: reputation changed")
	}
	t.Logf("step 4 rewards: points %d -> %d (not asserted: they need a settled lease)", before.RewardPts, after.RewardPts)
}
