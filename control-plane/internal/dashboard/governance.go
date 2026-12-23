package dashboard

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// GovernanceVoteView is one validator's vote on a live proposal.
type GovernanceVoteView struct {
	Voter   string `json:"voter"`
	Approve bool   `json:"approve"`
}

// GovernanceProposalView is one live proposal from pallet-governance. Status is
// "voting" while votes are collected and "approved" once two thirds have
// approved and the call waits for its timelock or its execution window.
type GovernanceProposalView struct {
	ID                uint32               `json:"id"`
	Proposer          string               `json:"proposer"`
	CreatedAtBlock    uint32               `json:"created_at_block"`
	Status            string               `json:"status"`
	ExecutableAtBlock uint32               `json:"executable_at_block,omitempty"`
	ExpiresAtBlock    uint32               `json:"expires_at_block,omitempty"`
	CallPalletIndex   uint8                `json:"call_pallet_index"`
	CallIndex         uint8                `json:"call_index"`
	CallHash          string               `json:"call_hash"`
	Approvals         int                  `json:"approvals"`
	Votes             []GovernanceVoteView `json:"votes"`
}

// GovernanceHistory is GET /api/v1/governance/proposals' response body. The
// scan covers the proposal ids from ScannedFrom to NextProposalID-1 at one
// finalized block. Executed and expired proposals are removed from chain
// storage, so they are not listed here.
type GovernanceHistory struct {
	GeneratedAt    string                   `json:"generated_at"`
	FinalizedBlock string                   `json:"finalized_block_hash"`
	NextProposalID uint32                   `json:"next_proposal_id"`
	ScannedFrom    uint32                   `json:"scanned_from"`
	ClosedNote     string                   `json:"closed_note"`
	Proposals      []GovernanceProposalView `json:"proposals"`
}

// governanceClosedNote is shown with every response so nobody reads the list as
// the full history: the chain drops a proposal once it is executed or expired.
const governanceClosedNote = "Les propositions exécutées ou expirées sont retirées de l'état on-chain ; seules les propositions encore vivantes apparaissent ici, parmi les identifiants scannés."

// governanceProposals serves the live pallet-governance proposals with their
// votes, read from finalized storage at one block. Ungated, like the other
// on-chain views: validator votes are public consensus state. Rate-limited,
// because each proposal id in the window is a chain read.
func (s *Server) governanceProposals(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if !s.allowRate(ctx, w, r, "governance-proposals") {
		return
	}
	if s.chain == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "blockchain status unavailable"})
		return
	}
	window := boundedQueryInt(r.URL.Query(), "window", blockchainbridge.DefaultGovernanceWindow, 1, blockchainbridge.MaxGovernanceWindow)

	head, err := s.chain.FinalizedHead(ctx)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "blockchain status unavailable"})
		return
	}
	list, err := blockchainbridge.ListGovernanceProposals(ctx, s.chain, head, uint32(window))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "governance proposals unavailable"})
		return
	}

	result := GovernanceHistory{
		GeneratedAt:    s.now().UTC().Format(time.RFC3339),
		FinalizedBlock: head,
		NextProposalID: list.NextProposalID,
		ScannedFrom:    list.ScannedFrom,
		ClosedNote:     governanceClosedNote,
		Proposals:      make([]GovernanceProposalView, 0, len(list.Live)),
	}
	for _, entry := range list.Live {
		result.Proposals = append(result.Proposals, governanceProposalView(entry))
	}
	writeJSON(w, http.StatusOK, result)
}

// governanceProposalView converts one chain record for the JSON response. The
// call's first two bytes are the RuntimeCall's pallet and call index.
func governanceProposalView(entry blockchainbridge.GovernanceProposalEntry) GovernanceProposalView {
	p := entry.Proposal
	view := GovernanceProposalView{
		ID:             entry.ID,
		Proposer:       "0x" + hex.EncodeToString(p.Proposer[:]),
		CreatedAtBlock: p.CreatedAt,
		Status:         "voting",
		CallHash:       "0x" + hex.EncodeToString(p.CallHash[:]),
		Approvals:      0,
		Votes:          make([]GovernanceVoteView, 0, len(p.Votes)),
	}
	if p.Approved {
		view.Status = "approved"
		view.ExecutableAtBlock = p.ExecutableAt
		view.ExpiresAtBlock = p.ExpiresAt
	}
	if len(p.Call) >= 2 {
		view.CallPalletIndex = p.Call[0]
		view.CallIndex = p.Call[1]
	}
	for _, vote := range p.Votes {
		view.Votes = append(view.Votes, GovernanceVoteView{
			Voter:   "0x" + hex.EncodeToString(vote.Voter[:]),
			Approve: vote.Approve,
		})
		if vote.Approve {
			view.Approvals++
		}
	}
	return view
}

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
		status, body := governanceUnavailable(err)
		writeJSON(w, status, body)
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

// governanceUnavailable maps a failed history read to a stable reason code. The
// reason says what the page can tell the reader; no internal detail leaves the
// server.
func governanceUnavailable(err error) (int, map[string]string) {
	if errors.Is(err, blockchainbridge.ErrGovernanceHistoryNotKept) {
		return http.StatusServiceUnavailable, map[string]string{
			"error":  "governance history unavailable",
			"reason": "runtime_without_history",
		}
	}
	return http.StatusServiceUnavailable, map[string]string{
		"error":  "governance history unavailable",
		"reason": "chain_unreadable",
	}
}
