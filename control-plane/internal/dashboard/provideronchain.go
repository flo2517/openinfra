package dashboard

import (
	"context"
	"net/http"
	"time"
)

// ProviderEarnings is a provider's Reward Point balance from
// pallet-rewards. Available separates "the chain answered" from "we could
// not ask": pallet-rewards declares RewardBalances with ValueQuery, so a
// provider that has never been credited has no storage entry and reads
// back as a legitimate 0. Rendering a failed read as 0 would tell a
// provider it has earned nothing, which is a different and much worse
// claim than "unknown".
type ProviderEarnings struct {
	Available    bool   `json:"available"`
	RewardPoints uint64 `json:"reward_points"`
}

// ProviderOnChain is GET /api/v1/provider/{provider_id}/onchain's response
// body, read at one finalized block.
type ProviderOnChain struct {
	ProviderID     string           `json:"provider_id"`
	GeneratedAt    string           `json:"generated_at"`
	FinalizedBlock string           `json:"finalized_block_hash"`
	Earnings       ProviderEarnings `json:"earnings"`
	// Partial is true when a read failed.
	Partial bool `json:"partial"`
}

// providerOnChain serves a provider's Reward Point balance.
//
// Ungated, like /api/v1/validator-scores/{provider_id} and the reputation
// and offer figures already on the public overview: every value here is
// finalized consensus state that anyone can read straight off the node's
// RPC. Gating it would protect nothing while implying a confidentiality
// the chain does not provide. It is rate-limited, because each call is
// real chain I/O.
func (s *Server) providerOnChain(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if !s.allowRate(ctx, w, r, "provider-onchain") {
		return
	}
	providerID := r.PathValue("provider_id")
	account, ok := s.providerOnChainAccount(ctx, w, providerID)
	if !ok {
		return
	}

	head, err := s.chain.FinalizedHead(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "blockchain status unavailable"})
		return
	}

	result := ProviderOnChain{
		ProviderID:     providerID,
		GeneratedAt:    s.now().UTC().Format(time.RFC3339),
		FinalizedBlock: head,
	}

	if points, err := s.chain.ProviderRewardPoints(ctx, account, head); err == nil {
		result.Earnings = ProviderEarnings{Available: true, RewardPoints: points}
	}
	result.Partial = !result.Earnings.Available

	writeJSON(w, http.StatusOK, result)
}
