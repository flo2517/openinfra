package dashboard

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/userauth"
)

// fakeQuorumChain is a minimal JSON-RPC stand-in for a Substrate node,
// serving exactly what the two ADR-047 §6 report paths read: system_health
// for the dependency probe, and ActiveValidatorSet at the finalized head.
// It exists so the degraded-quorum reporting is tested against a chosen
// active-set size instead of whatever the live dev chain happens to hold
// (the live-chain tests in this package stay skipped without
// OPENINFRA_TEST_SUBSTRATE_RPC_URL, matching their existing convention).
type fakeQuorumChain struct {
	activeSet [][32]byte
}

func (f *fakeQuorumChain) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		result, rpcErr := f.dispatch(request.Method, request.Params)
		response := map[string]any{"jsonrpc": "2.0", "id": request.ID}
		if rpcErr != nil {
			response["error"] = map[string]any{"code": -32000, "message": rpcErr.Error()}
		} else {
			response["result"] = result
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})
}

func (f *fakeQuorumChain) dispatch(method string, params json.RawMessage) (any, error) {
	switch method {
	case "system_health":
		return map[string]any{"peers": 4, "isSyncing": false, "shouldHavePeers": true}, nil
	case "chain_getFinalizedHead":
		return "0x" + hex.EncodeToString(make([]byte, 32)), nil
	case "state_getStorage":
		var args []string
		_ = json.Unmarshal(params, &args)
		if len(args) == 0 {
			return nil, fmt.Errorf("state_getStorage expects a key")
		}
		key, err := hex.DecodeString(args[0][2:])
		if err != nil {
			return nil, err
		}
		if len(key) == 32 {
			// A 32-byte key is a StorageValue with no map-key component:
			// on these paths the only one read is ActiveValidatorSet.
			return "0x" + hex.EncodeToString(encodeActiveSetSCALE(f.activeSet)), nil
		}
		// Any map entry (e.g. Validators[account], 32+16+32 bytes):
		// absent is a normal, reportable state (Found=false), not a read
		// failure -- the same answer a real chain gives for a key that was
		// never registered.
		return nil, nil
	default:
		return nil, fmt.Errorf("fakeQuorumChain: unhandled method %q", method)
	}
}

// encodeActiveSetSCALE renders a BoundedVec<AccountId32, _> the way the
// pallet stores it: a compact length prefix (single-byte mode, so at most
// 63 accounts) followed by that many 32-byte account ids in insertion
// order -- the ordering ActiveNetworkValidators's decoder and Committee's
// Go port both rely on.
func encodeActiveSetSCALE(set [][32]byte) []byte {
	if len(set) >= 64 {
		panic("fakeQuorumChain: compact big-integer mode not needed by these tests")
	}
	encoded := []byte{byte(len(set)) << 2}
	for _, account := range set {
		encoded = append(encoded, account[:]...)
	}
	return encoded
}

// newQuorumTestServer wires newAuthTestServer's real Server (real Postgres
// schema, real auth) with the fake chain, so the handler-level tests below
// exercise the actual HTTP endpoints end to end.
func newQuorumTestServer(t *testing.T, activeSet [][32]byte) *Server {
	t.Helper()
	_, server, _ := newAuthTestServer(t)
	fake := httptest.NewServer((&fakeQuorumChain{activeSet: activeSet}).handler())
	t.Cleanup(fake.Close)
	client, err := blockchainbridge.NewRPCClient(fake.URL, &http.Client{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	server.chain = client
	return server
}

// TestValidatorQuorumDegradedTracksTheMinQuorumBoundary pins the predicate
// itself at the boundary ADR-047 §6 names: below MinQuorum the degraded
// state holds, at MinQuorum it does not (the widest possible committee --
// min(TargetCommitteeSize, activeCount), scored provider excluded -- still
// reaches MinQuorum submissions exactly when activeCount >= MinQuorum).
func TestValidatorQuorumDegradedTracksTheMinQuorumBoundary(t *testing.T) {
	minQuorum := int(blockchainbridge.NetworkValidatorMinQuorum)
	cases := []struct {
		activeCount int
		want        bool
		reason      string
	}{
		{0, true, "an empty active set is below any positive MinQuorum"},
		{minQuorum - 1, true, "one short of MinQuorum, no committee can reach the submission count"},
		{minQuorum, false, "exactly MinQuorum is not degraded: a non-validator provider's committee spans the whole set"},
		{minQuorum + 1, false, "above MinQuorum, rounds can close"},
	}
	for _, testCase := range cases {
		if got := validatorQuorumDegraded(testCase.activeCount); got != testCase.want {
			t.Fatalf("validatorQuorumDegraded(%d) = %v, want %v -- %s", testCase.activeCount, got, testCase.want, testCase.reason)
		}
	}
}

// TestOperatorHealthReportsDegradedQuorumWithTheActiveCount is ADR-047 §6's
// core requirement on the operator surface: below MinQuorum the dashboard
// says "validator quorum degraded" and carries the active count (§6:
// "reports 'validator quorum degraded' with the active count").
func TestOperatorHealthReportsDegradedQuorumWithTheActiveCount(t *testing.T) {
	server := newQuorumTestServer(t, activeSetForTest(2))
	rawKey := issueSessionKey(t, server, userauth.RoleOperatorReadOnly)

	recorder := doAuthedGet(t, server.Handler(), "/api/v1/operator/health", rawKey)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response OperatorHealth
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	alert := findAlert(response.Alerts, "validator_quorum_degraded")
	if alert == nil {
		t.Fatalf("no validator_quorum_degraded alert with 2 active validators (< MinQuorum %d) in %+v", blockchainbridge.NetworkValidatorMinQuorum, response.Alerts)
	}
	if alert.Count != 2 {
		t.Fatalf("count = %d, want the 2 active validators §6 requires the report to carry", alert.Count)
	}
	if alert.Severity != "warning" || alert.Source == "" {
		t.Fatalf("alert = %+v, want a severity and a named source like every other alert", *alert)
	}
	if !strings.Contains(alert.Summary, "2") || !strings.Contains(alert.Summary, fmt.Sprint(blockchainbridge.NetworkValidatorMinQuorum)) {
		t.Fatalf("summary = %q, want it to state both the active count and the MinQuorum", alert.Summary)
	}
	// The empty-set alert is the ==0 case's; the two must stay distinct.
	if findAlert(response.Alerts, "no_active_validators") != nil {
		t.Fatal("a non-empty active set must not raise the no_active_validators alert")
	}
}

// TestOperatorHealthStaysQuietAtMinQuorum pins the other side of the
// boundary: at exactly MinQuorum active validators the protocol is not
// degraded, and an alert here would be permanent noise telling operators
// to fix a chain that can still close rounds.
func TestOperatorHealthStaysQuietAtMinQuorum(t *testing.T) {
	server := newQuorumTestServer(t, activeSetForTest(int(blockchainbridge.NetworkValidatorMinQuorum)))
	rawKey := issueSessionKey(t, server, userauth.RoleOperatorReadOnly)

	recorder := doAuthedGet(t, server.Handler(), "/api/v1/operator/health", rawKey)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response OperatorHealth
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if alert := findAlert(response.Alerts, "validator_quorum_degraded"); alert != nil {
		t.Fatalf("validator_quorum_degraded = %+v at exactly MinQuorum active validators, want no alert", *alert)
	}
	if alert := findAlert(response.Alerts, "no_active_validators"); alert != nil {
		t.Fatalf("no_active_validators = %+v with a non-empty active set, want no alert", *alert)
	}
}

// TestOperatorHealthKeepsTheEmptySetAlertDistinctFromDegraded pins the
// ==0 special case: an empty active set keeps its own, more specific alert
// (nothing can even be assigned), and does not also raise the degraded one.
func TestOperatorHealthKeepsTheEmptySetAlertDistinctFromDegraded(t *testing.T) {
	server := newQuorumTestServer(t, nil)
	rawKey := issueSessionKey(t, server, userauth.RoleOperatorReadOnly)

	recorder := doAuthedGet(t, server.Handler(), "/api/v1/operator/health", rawKey)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response OperatorHealth
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if findAlert(response.Alerts, "no_active_validators") == nil {
		t.Fatal("an empty active set must raise the no_active_validators alert")
	}
	if alert := findAlert(response.Alerts, "validator_quorum_degraded"); alert != nil {
		t.Fatalf("validator_quorum_degraded = %+v for the empty set, want the dedicated ==0 alert instead", *alert)
	}
}

// TestOperatorHealthReportsNothingAboutQuorumWhenTheChainIsUnreadable is
// the failure-mode discipline: "could not ask" is not "zero validators" and
// not "degraded". A configured-but-dead chain endpoint must raise no
// validator alert at all -- the dependency probe is what reports the chain's
// own state.
func TestOperatorHealthReportsNothingAboutQuorumWhenTheChainIsUnreadable(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close() // connection refused from here on
	client, err := blockchainbridge.NewRPCClient(deadURL, &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	server.chain = client

	rawKey := issueSessionKey(t, server, userauth.RoleOperatorReadOnly)
	recorder := doAuthedGet(t, server.Handler(), "/api/v1/operator/health", rawKey)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response OperatorHealth
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if alert := findAlert(response.Alerts, "validator_quorum_degraded"); alert != nil {
		t.Fatalf("validator_quorum_degraded = %+v despite the chain read failing, want no validator alert", *alert)
	}
	if alert := findAlert(response.Alerts, "no_active_validators"); alert != nil {
		t.Fatalf("no_active_validators = %+v despite the chain read failing, want no validator alert", *alert)
	}
	if findAlert(response.Alerts, "dependency_unavailable") == nil {
		t.Fatal("the dead chain must surface through the dependency probe instead")
	}
}

// TestValidatorHealthFlagsQuorumDegraded covers the public endpoint's
// machine-readable §6 signal: any Portal reading /api/v1/validator/health
// gets the degraded flag itself, not just the two counts to compare.
func TestValidatorHealthFlagsQuorumDegraded(t *testing.T) {
	server := newQuorumTestServer(t, activeSetForTest(2))
	recorder := doJSON(t, server.Handler(), http.MethodGet, "/api/v1/validator/health", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response ValidatorSet
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.QuorumDegraded {
		t.Fatalf("quorum_degraded = false with %d active validators (< MinQuorum %d), want true", response.ActiveCount, response.MinQuorum)
	}
	if response.ActiveCount != 2 || response.MinQuorum != blockchainbridge.NetworkValidatorMinQuorum {
		t.Fatalf("active_count = %d, min_quorum = %d, want 2 and %d", response.ActiveCount, response.MinQuorum, blockchainbridge.NetworkValidatorMinQuorum)
	}
}

// TestValidatorHealthReportsHealthyQuorumAtMinQuorum is the boundary's
// other side on the public endpoint.
func TestValidatorHealthReportsHealthyQuorumAtMinQuorum(t *testing.T) {
	server := newQuorumTestServer(t, activeSetForTest(int(blockchainbridge.NetworkValidatorMinQuorum)))
	recorder := doJSON(t, server.Handler(), http.MethodGet, "/api/v1/validator/health", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	var response ValidatorSet
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.QuorumDegraded {
		t.Fatalf("quorum_degraded = true at exactly MinQuorum (%d) active validators, want false", response.MinQuorum)
	}
}

// TestValidatorHealthOmitsDegradedFlagWhenTheChainIsUnreadable: the
// endpoint answers 503 on a failed active-set read, so the degraded flag
// is never computed from a failed read -- a Portal cannot mistake "could
// not ask" for "degraded".
func TestValidatorHealthOmitsDegradedFlagWhenTheChainIsUnreadable(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	client, err := blockchainbridge.NewRPCClient("http://127.0.0.1:1", &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	server.chain = client

	recorder := doJSON(t, server.Handler(), http.MethodGet, "/api/v1/validator/health", nil)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 when the chain read fails", recorder.Code)
	}
}

// TestValidatorQuorumReportingIsReadOnly pins ADR-047 §6's "Nothing falls
// back to a root path": the fake chain records every JSON-RPC method it is
// asked for, and neither report endpoint may submit anything. A write would
// show up as author_submitExtrinsic (or any method outside the read-only
// allowlist below).
func TestValidatorQuorumReportingIsReadOnly(t *testing.T) {
	allowed := map[string]bool{
		"system_health":          true,
		"chain_getFinalizedHead": true,
		"state_getStorage":       true,
	}
	var seen []string
	var mutex sync.Mutex
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     any             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mutex.Lock()
		seen = append(seen, request.Method)
		mutex.Unlock()
		result, rpcErr := (&fakeQuorumChain{activeSet: activeSetForTest(2)}).dispatch(request.Method, request.Params)
		response := map[string]any{"jsonrpc": "2.0", "id": request.ID}
		if rpcErr != nil {
			response["error"] = map[string]any{"code": -32000, "message": rpcErr.Error()}
		} else {
			response["result"] = result
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(fake.Close)
	client, err := blockchainbridge.NewRPCClient(fake.URL, &http.Client{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	_, server, _ := newAuthTestServer(t)
	server.chain = client
	rawKey := issueSessionKey(t, server, userauth.RoleOperatorReadOnly)

	for _, path := range []string{"/api/v1/operator/health", "/api/v1/validator/health"} {
		recorder := doAuthedGet(t, server.Handler(), path, rawKey)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", path, recorder.Code, recorder.Body.String())
		}
	}

	mutex.Lock()
	defer mutex.Unlock()
	if len(seen) == 0 {
		t.Fatal("the fake chain was never called -- the test proves nothing")
	}
	for _, method := range seen {
		if !allowed[method] {
			t.Fatalf("method %q is not a read: ADR-047 §6 forbids the reporting path falling back to any root (or other) write path", method)
		}
	}
}
