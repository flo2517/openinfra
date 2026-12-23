package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func governanceTestAccount(seed byte) [32]byte {
	var a [32]byte
	for i := range a {
		a[i] = seed
	}
	return a
}

// A voting proposal shows its votes and approvals, and carries no execution
// window. Its call is identified by pallet and call index, with the call hash.
func TestGovernanceProposalViewShowsVotingProposal(t *testing.T) {
	entry := blockchainbridge.GovernanceProposalEntry{
		ID: 7,
		Proposal: blockchainbridge.GovernanceProposal{
			Proposer:  governanceTestAccount(0xA1),
			Call:      []byte{27, 3, 0xFF},
			CallHash:  governanceTestAccount(0xCC),
			CreatedAt: 120,
			Votes: []blockchainbridge.GovernanceVote{
				{Voter: governanceTestAccount(0xB1), Approve: true},
				{Voter: governanceTestAccount(0xB2), Approve: false},
			},
		},
	}
	view := governanceProposalView(entry)
	if view.ID != 7 || view.Status != "voting" || view.Approvals != 1 {
		t.Fatalf("voting view wrong: %+v", view)
	}
	if view.ExecutableAtBlock != 0 || view.ExpiresAtBlock != 0 {
		t.Fatalf("a voting proposal must not show an execution window: %+v", view)
	}
	if view.CallPalletIndex != 27 || view.CallIndex != 3 {
		t.Fatalf("call indices = %d/%d, want 27/3", view.CallPalletIndex, view.CallIndex)
	}
	if !strings.HasPrefix(view.Proposer, "0x") || len(view.Proposer) != 2+64 {
		t.Fatalf("proposer must be a 0x-prefixed 32-byte hex string, got %q", view.Proposer)
	}
	if len(view.Votes) != 2 || view.Votes[0].Approve != true || view.Votes[1].Approve != false {
		t.Fatalf("votes wrong: %+v", view.Votes)
	}
}

// An approved proposal shows the block window it can be executed in, so a
// reader can tell it apart from one still being voted on.
func TestGovernanceProposalViewShowsApprovedWindow(t *testing.T) {
	view := governanceProposalView(blockchainbridge.GovernanceProposalEntry{
		ID: 2,
		Proposal: blockchainbridge.GovernanceProposal{
			Approved: true, ExecutableAt: 500, ExpiresAt: 900,
		},
	})
	if view.Status != "approved" || view.ExecutableAtBlock != 500 || view.ExpiresAtBlock != 900 {
		t.Fatalf("approved view wrong: %+v", view)
	}
	if view.Votes == nil {
		t.Fatal("votes must serialize as an empty list, not null")
	}
}

// The handler answers 503 when the chain is not configured, and never an empty
// list that would look like "no proposals".
func TestGovernanceProposalsWithoutChainIsUnavailable(t *testing.T) {
	server := &Server{now: time.Now}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/governance/proposals", nil)
	recorder := httptest.NewRecorder()
	server.governanceProposals(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body: %s)", recorder.Code, recorder.Body.String())
	}
}

// The closed-proposal note travels with every response, so the list is never
// read as the full history.
func TestGovernanceHistoryCarriesTheClosedNote(t *testing.T) {
	body, err := json.Marshal(GovernanceHistory{ClosedNote: governanceClosedNote, Proposals: []GovernanceProposalView{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"closed_note"`) || !strings.Contains(string(body), `"proposals":[]`) {
		t.Fatalf("history JSON lacks the closed note or an empty array: %s", body)
	}
}
