package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// governanceNode serves testdata/governance-history.json, the storage the
// runtime's own types produced, as a node at finalized block 10_000 would,
// with the metadata committed for the SDKs.
// governanceFixtureSpec is the runtime spec the fixture chain reports. A test
// sets it below GovernanceHistorySpec to read an older chain.
var governanceFixtureSpec uint32 = supportedSpecVersion

func governanceNode(t *testing.T, change func(storage map[string]string)) *RPCClient {
	t.Helper()
	raw, err := os.ReadFile("testdata/governance-history.json")
	if err != nil {
		t.Fatal(err)
	}
	storage := map[string]string{}
	if err := json.Unmarshal(raw, &storage); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(storage)
	}
	encoded, err := os.ReadFile("../../../sdk/metadata/runtime-metadata.hex")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := decodeHex(strings.TrimSpace(string(encoded)))
	if err != nil {
		t.Fatal(err)
	}
	metadata := &fakeMetadataChain{versions: []uint32{14}, blobFor: map[uint32][]byte{14: blob}}

	type request struct {
		ID     uint64 `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	const head = "0xfeed"
	answer := func(req request) any {
		if req.Method != "chain_getFinalizedHead" && req.Params[len(req.Params)-1] != head {
			t.Errorf("%s was not read at the finalized head: %v", req.Method, req.Params)
		}
		switch req.Method {
		case "chain_getFinalizedHead":
			return head
		case "state_getRuntimeVersion":
			return map[string]any{"specVersion": governanceFixtureSpec, "transactionVersion": supportedTransactionVersion}
		case "chain_getHeader":
			return map[string]string{"number": "0x2710"}
		case "state_getStorage":
			if value, found := storage[req.Params[0].(string)]; found {
				return value
			}
			return nil
		case "state_getKeysPaged":
			keys := []string{}
			for key := range storage {
				if strings.HasPrefix(key, req.Params[0].(string)) {
					keys = append(keys, key)
				}
			}
			slices.Sort(keys)
			return keys
		}
		t.Errorf("unexpected method %s", req.Method)
		return nil
	}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		reply := func(req request) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": answer(req)}
		}
		if bytes.HasPrefix(body.Bytes(), []byte("[")) {
			var batch []request
			if err := json.Unmarshal(body.Bytes(), &batch); err != nil {
				t.Error(err)
			}
			out := []map[string]any{}
			for _, req := range batch {
				out = append(out, reply(req))
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		var req request
		if err := json.Unmarshal(body.Bytes(), &req); err != nil {
			t.Error(err)
		}
		if req.Method == "state_call" {
			r.Body = io.NopCloser(&body)
			metadata.handler(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(reply(req))
	}))
	t.Cleanup(node.Close)
	client, err := NewRPCClient(node.URL, node.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestTheGovernanceHistoryIsReadFromTheRuntimesOwnStorage(t *testing.T) {
	history, err := governanceNode(t, nil).FinalizedGovernanceHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if history.Block != 10_000 || history.EndedTotal != 302 {
		t.Fatalf("block %d and %d ended in all, want 10000 and 302", history.Block, history.EndedTotal)
	}

	type live struct {
		id     uint32
		stage  GovernanceStage
		votes  int
		closes uint32
	}
	var gotLive []live
	for _, p := range history.Live {
		gotLive = append(gotLive, live{p.ID, p.Stage, len(p.Votes), p.VotingEndsAt - p.CreatedAt})
		if name := CallNameAt(RuntimeNamesSpec, [2]byte(p.Call[:2])); name != "ProviderRegistry.set_status" {
			t.Errorf("proposal %d carries %s", p.ID, name)
		}
	}
	const period = 3_600
	wantLive := []live{{11, GovernanceTimelocked, 3, period}, {10, GovernanceVoting, 2, period}, {8, GovernanceStale, 0, period}}
	if !reflect.DeepEqual(gotLive, wantLive) {
		t.Errorf("live proposals\n got %+v\nwant %+v", gotLive, wantLive)
	}

	want := []EndedGovernanceProposal{
		{ID: 7, CallIndex: [2]byte{21, 4}, Outcome: GovernanceOutdated},
		{ID: 6, CallIndex: [2]byte{10, 1}, Outcome: GovernanceExpired, Approvals: 1, Rejections: 2},
		{ID: 5, CallIndex: [2]byte{10, 1}, Approved: true, Outcome: GovernanceExpired, Approvals: 3},
		{ID: 4, CallIndex: [2]byte{10, 1}, Approved: true, Outcome: GovernanceFailed, Error: "Token.Frozen", Approvals: 3},
		{ID: 3, CallIndex: [2]byte{21, 4}, Approved: true, Outcome: GovernanceFailed, Error: "BadOrigin", Approvals: 3},
		{ID: 2, CallIndex: [2]byte{21, 4}, Approved: true, Outcome: GovernanceFailed, Error: "Governance.AlreadyAdmitted", Approvals: 3},
		{ID: 1, CallIndex: [2]byte{0, 9}, Approved: true, Outcome: GovernanceExecuted, AsRoot: true, Approvals: 4},
		{ID: 0, CallIndex: [2]byte{10, 1}, Approved: true, Outcome: GovernanceExecuted, Approvals: 3, Rejections: 1},
	}
	for i := range want {
		want[i].CreatedAt, want[i].EndedAt = 100+want[i].ID, 1_000+want[i].ID
		if i < len(history.Ended) {
			if history.Ended[i].CallHash == ([32]byte{}) {
				t.Errorf("proposal %d has no call hash", history.Ended[i].ID)
			}
			history.Ended[i].CallHash = [32]byte{}
		}
	}
	if !reflect.DeepEqual(history.Ended, want) {
		t.Errorf("ended proposals\n got %+v\nwant %+v", history.Ended, want)
	}
	if name := CallNameAt(RuntimeNamesSpec, want[6].CallIndex); name != "System.authorize_upgrade" {
		t.Errorf("call 0/9 is named %s", name)
	}
}

func TestAChainWithNoProposalGivesAnEmptyHistory(t *testing.T) {
	history, err := governanceNode(t, func(storage map[string]string) { clear(storage) }).FinalizedGovernanceHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Live)+len(history.Ended) != 0 || history.EndedTotal != 0 {
		t.Fatalf("want nothing, got %+v", history)
	}
}

func TestAnUnreadableResultIsAnErrorNotAGap(t *testing.T) {
	prefix := "0x" + hex.EncodeToString(governanceItemPrefix("EndedProposals"))
	for name, broken := range map[string]func(string) string{
		"truncated":                   func(v string) string { return v[:len(v)-2] },
		"trailing byte":               func(v string) string { return v + "00" },
		"unknown outcome":             func(v string) string { return v[:2+76] + "09" + v[2+78:] },
		"shorter than its fixed part": func(string) string { return "0x00" },
	} {
		_, err := governanceNode(t, func(storage map[string]string) {
			for key, value := range storage {
				if strings.HasPrefix(key, prefix) {
					storage[key] = broken(value)
					return
				}
			}
		}).FinalizedGovernanceHistory(context.Background())
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestTheStageFollowsThePalletsBounds(t *testing.T) {
	open := LiveGovernanceProposal{VotingEndsAt: 100}
	approved := LiveGovernanceProposal{VotingEndsAt: 100}
	approved.Approved, approved.ExecutableAt, approved.ExpiresAt = true, 200, 300
	for _, c := range []struct {
		proposal LiveGovernanceProposal
		stale    bool
		block    uint32
		want     GovernanceStage
	}{
		{open, false, 98, GovernanceVoting},
		{open, false, 99, GovernanceClosed},
		{open, true, 98, GovernanceStale},
		{approved, false, 198, GovernanceTimelocked},
		{approved, false, 199, GovernanceExecutable},
		{approved, false, 298, GovernanceExecutable},
		{approved, false, 299, GovernanceClosed},
		{approved, true, 199, GovernanceStale},
	} {
		if got := governanceStage(c.proposal, c.stale, c.block); got != c.want {
			t.Errorf("approved %t, stale %t, block %d: %s, want %s", c.proposal.Approved, c.stale, c.block, got, c.want)
		}
	}
}

func TestDispatchErrorsAreNamedWithTheirSize(t *testing.T) {
	for _, c := range []struct {
		data []byte
		name string
		size int
	}{
		{[]byte{0, 9}, "Other", 1},
		{[]byte{3, 17, 0, 0, 0, 0, 9}, "Escrow.Paused", 6},
		{[]byte{3, 200, 1, 0, 0, 0}, "pallet 200 error 1", 6},
		{[]byte{8, 1}, "Arithmetic.Overflow", 2},
		{[]byte{9, 1}, "Transactional.NoLayer", 2},
		{[]byte{14, 4}, "Trie error 4", 2},
		{[]byte{13}, "RootNotAllowed", 1},
	} {
		name, size, err := decodeDispatchError(c.data)
		if err != nil || name != c.name || size != c.size {
			t.Errorf("%v: %q, %d, %v, want %q, %d", c.data, name, size, err, c.name, c.size)
		}
	}
	for _, data := range [][]byte{nil, {15}, {3, 1, 2}, {7}} {
		if _, _, err := decodeDispatchError(data); err == nil {
			t.Errorf("%v: want an error", data)
		}
	}
}

// The hand-written lists that older code uses name the same errors.
func TestTheRuntimeNamesAgreeWithTheHandWrittenLists(t *testing.T) {
	for pallet, names := range map[byte][]string{
		governancePalletIndex: governanceErrorNames, escrowPalletIndex: escrowErrorNames, rewardsPalletIndex: rewardsErrorNames,
	} {
		for code := range names {
			if got, want := errorName(pallet, byte(code)), moduleErrorName(pallet, byte(code)); got != want {
				t.Errorf("pallet %d error %d is %s in one and %s in the other", pallet, code, got, want)
			}
		}
	}
	if got := CallNameAt(RuntimeNamesSpec, [2]byte{99, 1}); got != "pallet 99 call 1" {
		t.Errorf("an unknown call is named %q", got)
	}
}

func TestAnOlderRuntimeIsReportedAsNotKeepingHistory(t *testing.T) {
	governanceFixtureSpec = GovernanceHistorySpec - 1
	t.Cleanup(func() { governanceFixtureSpec = supportedSpecVersion })

	_, err := governanceNode(t, nil).FinalizedGovernanceHistory(context.Background())
	if !errors.Is(err, ErrGovernanceHistoryNotKept) {
		t.Fatalf("err = %v, want ErrGovernanceHistoryNotKept (an empty ended list would be wrong here)", err)
	}
}

// A module error means another error on another runtime, so its name is used
// only on the version the names were generated for.
func TestErrorNamesAreUsedOnlyOnTheirOwnVersion(t *testing.T) {
	const other = RuntimeNamesSpec + 1
	otherSpec := fmt.Sprintf("spec %d", other)
	if got := errorNamer(RuntimeNamesSpec)(17, 0); got != "Escrow.Paused" {
		t.Fatalf("on spec %d the error is named %q", RuntimeNamesSpec, got)
	}
	got := errorNamer(other)(17, 0)
	if got == "Escrow.Paused" || !strings.HasPrefix(got, "pallet 17 error 0") || !strings.Contains(got, otherSpec) {
		t.Fatalf("on %s the error is named %q, want the bare indices and the reason", otherSpec, got)
	}
	data := []byte{3, 17, 0, 0, 0, 0, 9}
	if name, size, err := decodeDispatchErrorWith(data, errorNamer(other)); err != nil || size != 6 || !strings.HasPrefix(name, "pallet 17 error 0") {
		t.Fatalf("dispatch error on %s: %q, %d, %v", otherSpec, name, size, err)
	}
}

// A call index means another call on another runtime, so the names are used
// only on the version they were generated for.
func TestCallNamesAreUsedOnlyOnTheirOwnVersion(t *testing.T) {
	const other = RuntimeNamesSpec + 1
	namesSpec, otherSpec := fmt.Sprintf("spec %d", RuntimeNamesSpec), fmt.Sprintf("spec %d", other)
	index := [2]byte{0, 9}
	if got := CallNameAt(RuntimeNamesSpec, index); got != "System.authorize_upgrade" {
		t.Fatalf("on spec %d the call is named %q", RuntimeNamesSpec, got)
	}
	got := CallNameAt(other, index)
	if got == "System.authorize_upgrade" || !strings.HasPrefix(got, "pallet 0 call 9") {
		t.Fatalf("on %s the call is named %q, want the bare indices", otherSpec, got)
	}
	if !strings.Contains(got, namesSpec) || !strings.Contains(got, otherSpec) {
		t.Errorf("on %s the reason is missing: %q", otherSpec, got)
	}
}
