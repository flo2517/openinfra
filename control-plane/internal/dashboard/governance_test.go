package dashboard

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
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
	recorder = httptest.NewRecorder()
	server.governance(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/governance", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("history: status = %d, want 503 (body: %s)", recorder.Code, recorder.Body.String())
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

func TestTheGovernanceViewNamesProposalsAndResults(t *testing.T) {
	voting := blockchainbridge.LiveGovernanceProposal{ID: 9, Stage: blockchainbridge.GovernanceVoting, VotingEndsAt: 4_000}
	voting.Call, voting.CreatedAt = []byte{10, 1, 7}, 400
	voting.Votes = []blockchainbridge.GovernanceVote{{Voter: [32]byte{2}, Approve: true}}
	view := newGovernanceView(blockchainbridge.GovernanceHistory{
		Block: 500,
		Live:  []blockchainbridge.LiveGovernanceProposal{voting},
		Ended: []blockchainbridge.EndedGovernanceProposal{{
			ID: 3, CallIndex: [2]byte{21, 4}, Approved: true, Outcome: blockchainbridge.GovernanceFailed,
			Error: "Governance.AlreadyAdmitted", Approvals: 3, Rejections: 1, CreatedAt: 100, EndedAt: 300,
		}},
		EndedTotal: 12,
	}, time.Unix(0, 0))
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	zeros := strings.Repeat("0", 64)
	want := `{"generated_at":"1970-01-01T00:00:00Z","finalized_block":500,"live":[{"proposal_id":9,"stage":"voting",` +
		`"call":"ProviderRegistry.set_status","call_hash":"` + zeros + `","call_bytes":"0a0107","proposer":"` + zeros + `",` +
		`"created_at_block":400,"voting_ends_at_block":4000,"votes":[{"validator":"02` + zeros[2:] + `","approve":true}]}],` +
		`"ended":[{"proposal_id":3,"outcome":"failed","approved":true,"error":"Governance.AlreadyAdmitted",` +
		`"call":"Governance.admit_validator","call_hash":"` + zeros + `","approvals":3,"rejections":1,` +
		`"created_at_block":100,"ended_at_block":300}],"ended_total":12}`
	if string(encoded) != want {
		t.Fatalf("got\n%s\nwant\n%s", encoded, want)
	}
	// No proposal is an empty list, never null.
	empty, _ := json.Marshal(newGovernanceView(blockchainbridge.GovernanceHistory{}, time.Unix(0, 0)))
	if !strings.Contains(string(empty), `"live":[],"ended":[]`) {
		t.Fatalf("empty history: %s", empty)
	}
}

// The route needs no account, says so when the chain does not answer, and
// reads the chain once for clients that follow each other closely.
func TestTheGovernanceRouteIsPublicAndCached(t *testing.T) {
	encoded, err := os.ReadFile("../../../sdk/metadata/runtime-metadata.hex")
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.TrimPrefix(strings.TrimSpace(string(encoded)), "0x")
	heads, down := 0, true
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     uint64 `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if down || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		var result any
		switch req.Method {
		case "chain_getFinalizedHead":
			heads++
			result = "0xfeed"
		case "chain_getHeader":
			result = map[string]string{"number": "0x10"}
		case "state_getKeysPaged":
			result = []string{}
		case "state_getRuntimeVersion":
			result = map[string]any{"specVersion": blockchainbridge.GovernanceHistorySpec, "transactionVersion": 1}
		case "state_call":
			if req.Params[0] == "Metadata_metadata_versions" {
				result = "0x040e000000"
				break
			}
			// Some(bytes), with the four-byte form of a SCALE compact length.
			size := uint32(len(blob)/2)<<2 | 2
			prefix := []byte{1, byte(size), byte(size >> 8), byte(size >> 16), byte(size >> 24)}
			result = "0x" + hex.EncodeToString(prefix) + blob
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer node.Close()
	chain, err := blockchainbridge.NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	server := New(nil, nil, chain, nil, nil, nil, nil)
	now := time.Unix(1_000, 0)
	server.now = func() time.Time { return now }
	get := func() (int, string) {
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/governance", nil))
		return recorder.Code, recorder.Body.String()
	}

	if code, body := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("chain down: %d %s", code, body)
	}
	down = false
	// The failure answers for a moment, so the node is not asked again at once.
	if code, _ := get(); code != http.StatusServiceUnavailable || heads != 0 {
		t.Fatalf("right after a failure: %d, %d reads", code, heads)
	}
	now = now.Add(governanceFailureTime)
	for range 3 {
		if code, body := get(); code != http.StatusOK || !strings.Contains(body, `"finalized_block":16`) {
			t.Fatalf("status %d, body %s", code, body)
		}
	}
	if heads != 1 {
		t.Fatalf("three requests read the chain %d times, want 1", heads)
	}
	now = now.Add(governanceCacheTime)
	if _, _ = get(); heads != 2 {
		t.Fatalf("an expired answer was served again (%d reads)", heads)
	}
}

// Clients that arrive during a read share it, and one of them leaving does not
// cancel it for the others.
func TestAClientThatLeavesDoesNotStopTheGovernanceRead(t *testing.T) {
	var reads atomic.Int32
	asked, answer := make(chan struct{}), make(chan struct{})
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reads.Add(1) == 1 {
			close(asked)
		}
		select {
		case <-answer:
		case <-r.Context().Done():
			t.Error("the read was cancelled")
		}
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer node.Close()
	chain, err := blockchainbridge.NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	server := New(nil, nil, chain, nil, nil, nil, nil)

	first, leave := context.WithCancel(t.Context())
	left := make(chan error)
	go func() {
		_, err := server.governanceView(first)
		left <- err
	}()
	<-asked
	leave()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Fatalf("the client that left got %v", err)
	}
	stayed := make(chan error)
	go func() {
		_, err := server.governanceView(t.Context())
		stayed <- err
	}()
	close(answer)
	if err := <-stayed; err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("the client that stayed got %v, want the node's refusal", err)
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("the node was asked %d times, want 1", n)
	}
}

func TestAnUnreadableChainAndAnOlderRuntimeGetDifferentReasons(t *testing.T) {
	status, older := governanceUnavailable(blockchainbridge.ErrGovernanceHistoryNotKept)
	if status != http.StatusServiceUnavailable || older["reason"] != "runtime_without_history" {
		t.Fatalf("older runtime: status %d body %v", status, older)
	}
	status, unreadable := governanceUnavailable(errors.New("dial tcp 10.0.0.5:9944: connection refused"))
	if status != http.StatusServiceUnavailable || unreadable["reason"] != "chain_unreadable" {
		t.Fatalf("unreadable chain: status %d body %v", status, unreadable)
	}
	// The body carries the reason and a generic message only, never the error text.
	for _, body := range []map[string]string{older, unreadable} {
		if strings.Contains(body["error"], "10.0.0.5") || strings.Contains(body["reason"], "connection") {
			t.Fatalf("internal detail leaked: %v", body)
		}
	}
}
