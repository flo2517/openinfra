package dashboard

import (
	"context"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// governanceCacheTime is how long one read of the governance history answers
// every client: the route is public, and one read costs the node up to
// several hundred storage lookups.
const governanceCacheTime = 10 * time.Second

// governanceCache holds the last history read from the chain. The lock is held
// during a read, so clients that arrive meanwhile share it.
type governanceCache struct {
	mu     sync.Mutex
	at     time.Time
	result *GovernanceView
}

// GovernanceVote is one validator's vote on a live proposal.
type GovernanceVote struct {
	Validator string `json:"validator"`
	Approve   bool   `json:"approve"`
}

// LiveProposal is a proposal that has not ended.
type LiveProposal struct {
	ProposalID uint32 `json:"proposal_id"`
	// Stage is voting, timelocked, executable, closed or outdated. The last two
	// only wait for someone to remove the proposal.
	Stage        string `json:"stage"`
	Call         string `json:"call"`
	CallHash     string `json:"call_hash"`
	CallBytes    string `json:"call_bytes"`
	Proposer     string `json:"proposer"`
	CreatedAt    uint32 `json:"created_at_block"`
	VotingEndsAt uint32 `json:"voting_ends_at_block"`
	// ExecutableAt and ExpiresAt are set once it is approved.
	ExecutableAt uint32           `json:"executable_at_block,omitempty"`
	ExpiresAt    uint32           `json:"expires_at_block,omitempty"`
	Votes        []GovernanceVote `json:"votes"`
}

// EndedProposal is the result the chain keeps of a proposal that ended.
type EndedProposal struct {
	ProposalID uint32 `json:"proposal_id"`
	// Outcome is executed, failed, expired or outdated.
	Outcome    string `json:"outcome"`
	Approved   bool   `json:"approved"`
	AsRoot     bool   `json:"as_root,omitempty"`
	Error      string `json:"error,omitempty"`
	Call       string `json:"call"`
	CallHash   string `json:"call_hash"`
	Approvals  uint32 `json:"approvals"`
	Rejections uint32 `json:"rejections"`
	CreatedAt  uint32 `json:"created_at_block"`
	EndedAt    uint32 `json:"ended_at_block"`
}

// GovernanceView is GET /api/v1/governance's response body, newest first.
type GovernanceView struct {
	GeneratedAt    string          `json:"generated_at"`
	FinalizedBlock uint32          `json:"finalized_block"`
	Live           []LiveProposal  `json:"live"`
	Ended          []EndedProposal `json:"ended"`
	// EndedTotal is above len(ended) once the chain has dropped older results.
	EndedTotal uint64 `json:"ended_total"`
}

// governance serves the live proposals and the results of the ended ones
// (ADR-049 Amendment 7). Public and rate-limited like providerOnChain: it is
// finalized chain state anyone can read.
func (s *Server) governance(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if !s.allowRate(ctx, w, r, "governance") {
		return
	}
	view, err := s.governanceView(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "governance history unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) governanceView(ctx context.Context) (*GovernanceView, error) {
	s.governed.mu.Lock()
	defer s.governed.mu.Unlock()
	if s.governed.result != nil && s.now().Sub(s.governed.at) < governanceCacheTime {
		return s.governed.result, nil
	}
	history, err := s.chain.FinalizedGovernanceHistory(ctx)
	if err != nil {
		return nil, err
	}
	s.governed.at = s.now()
	s.governed.result = newGovernanceView(history, s.governed.at)
	return s.governed.result, nil
}

func newGovernanceView(history blockchainbridge.GovernanceHistory, now time.Time) *GovernanceView {
	view := &GovernanceView{
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		FinalizedBlock: history.Block,
		Live:           []LiveProposal{},
		Ended:          []EndedProposal{},
		EndedTotal:     history.EndedTotal,
	}
	for _, p := range history.Live {
		live := LiveProposal{
			ProposalID:   p.ID,
			Stage:        string(p.Stage),
			CallHash:     hex.EncodeToString(p.CallHash[:]),
			CallBytes:    hex.EncodeToString(p.Call),
			Proposer:     hex.EncodeToString(p.Proposer[:]),
			CreatedAt:    p.CreatedAt,
			VotingEndsAt: p.VotingEndsAt,
			ExecutableAt: p.ExecutableAt,
			ExpiresAt:    p.ExpiresAt,
			Votes:        []GovernanceVote{},
		}
		if len(p.Call) >= 2 {
			live.Call = blockchainbridge.CallName([2]byte(p.Call[:2]))
		}
		for _, vote := range p.Votes {
			live.Votes = append(live.Votes, GovernanceVote{Validator: hex.EncodeToString(vote.Voter[:]), Approve: vote.Approve})
		}
		view.Live = append(view.Live, live)
	}
	for _, p := range history.Ended {
		view.Ended = append(view.Ended, EndedProposal{
			ProposalID: p.ID,
			Outcome:    string(p.Outcome),
			Approved:   p.Approved,
			AsRoot:     p.AsRoot,
			Error:      p.Error,
			Call:       blockchainbridge.CallName(p.CallIndex),
			CallHash:   hex.EncodeToString(p.CallHash[:]),
			Approvals:  p.Approvals,
			Rejections: p.Rejections,
			CreatedAt:  p.CreatedAt,
			EndedAt:    p.EndedAt,
		})
	}
	return view
}
