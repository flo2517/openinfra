package networkvalidator

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// dashboardFor serves the dashboard's agent-endpoint answer for account and
// counts how often it is asked.
func dashboardFor(t *testing.T, account [32]byte, endpoint string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"agent_endpoint":%q,"public_key":%q}`, endpoint, hex.EncodeToString(account[:]))
	}))
	t.Cleanup(server.Close)
	return server
}

func clientFor(t *testing.T, dashboard string, records *RecordReader) *ChallengeClient {
	t.Helper()
	resolver, err := NewEndpointResolver(dashboard)
	if err != nil {
		t.Fatal(err)
	}
	return NewChallengeClient(ChallengeClientConfig{Resolver: resolver, Records: records})
}

// A valid signed record is used for the endpoint, and the dashboard is not asked.
func TestTheSignedRecordIsUsedBeforeTheDashboard(t *testing.T) {
	signer := rrKey(3)
	account := accountOf(signer)
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, account, rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.9:7443"), &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.1:7443", &dashboardHits)

	client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
	ep, err := client.endpointFor(context.Background(), providerIDHex(account), &account, true)
	if err != nil {
		t.Fatal(err)
	}
	if ep.AgentEndpoint != "203.0.113.9:7443" {
		t.Fatalf("want the record's endpoint, got %q", ep.AgentEndpoint)
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked when a valid record is held, asked %d times", dashboardHits.Load())
	}
}

// With no valid record held, the dashboard answers, as before this wiring.
func TestTheDashboardAnswersWhenNoRecordIsHeld(t *testing.T) {
	signer := rrKey(4)
	account := accountOf(signer)
	other := accountOf(rrKey(5))
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, other, rrRecord(rrKey(5), rrGenesis, rrNow-10, "203.0.113.9:7443"), &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.1:7443", &dashboardHits)

	client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
	ep, err := client.endpointFor(context.Background(), providerIDHex(account), &account, true)
	if err != nil {
		t.Fatal(err)
	}
	if ep.AgentEndpoint != "198.51.100.1:7443" || dashboardHits.Load() != 1 {
		t.Fatalf("want the dashboard's endpoint once, got %q after %d asks", ep.AgentEndpoint, dashboardHits.Load())
	}
}

// Declared bandwidth never wraps: a huge kbps figure clamps to the int32 maximum.
func TestDeclaredBandwidthIsClampedNotWrapped(t *testing.T) {
	if got := mbps(math.MaxUint64); got != math.MaxInt32 {
		t.Fatalf("a huge figure must clamp to MaxInt32, got %d", got)
	}
	if got := mbps(2_500); got != 2 {
		t.Fatalf("2500 kbps is 2 Mbps, got %d", got)
	}
}
