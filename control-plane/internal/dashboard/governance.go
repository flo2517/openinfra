package dashboard

import (
	"context"
	"encoding/hex"
	"net/http"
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
