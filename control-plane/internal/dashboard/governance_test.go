package dashboard

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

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
