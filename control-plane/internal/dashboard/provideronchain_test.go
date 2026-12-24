package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A failed chain read must not serialize as an earned balance of zero.
// "You have earned nothing" and "we could not ask the chain" are
// different statements to make to a provider, and pallet-rewards'
// ValueQuery declaration means a genuine zero is a perfectly normal
// answer -- so the distinction cannot live in the number alone.
//
// Same shape as TestOverviewReportsUnavailableValidatorSetDistinctlyFromZero,
// and for the same reason: pin the JSON contract so a later refactor
// cannot quietly drop the flag and leave the number speaking for itself.
func TestProviderEarningsDistinguishUnavailableFromZero(t *testing.T) {
	unavailable, err := json.Marshal(ProviderEarnings{Available: false})
	if err != nil {
		t.Fatal(err)
	}
	genuineZero, err := json.Marshal(ProviderEarnings{Available: true, RewardPoints: 0})
	if err != nil {
		t.Fatal(err)
	}
	if string(unavailable) == string(genuineZero) {
		t.Fatalf("a failed read and a real zero balance serialize identically: %s", unavailable)
	}
	if want := `{"available":false,"reward_points":0}`; string(unavailable) != want {
		t.Fatalf("unavailable = %s, want %s", unavailable, want)
	}
}

// The route exists, is reachable without authentication (it serves
// finalized consensus state anyone can read off the node), and resolves
// the provider before touching the chain -- so an unknown provider_id is
// a 404 rather than a chain round trip.
func TestProviderOnChainRejectsAnUnknownProvider(t *testing.T) {
	_, server, _ := newAuthTestServer(t)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/provider/does-not-exist/onchain", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", recorder.Code, recorder.Body.String())
	}
}

func TestProviderOnChainRejectsAnOversizedProviderID(t *testing.T) {
	_, server, _ := newAuthTestServer(t)

	oversized := make([]byte, maxProviderIDLength+1)
	for i := range oversized {
		oversized[i] = 'a'
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/provider/"+string(oversized)+"/onchain", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body: %s)", recorder.Code, recorder.Body.String())
	}
}
