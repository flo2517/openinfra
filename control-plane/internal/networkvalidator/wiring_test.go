package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"github.com/openinfra/network/internal/blockchainbridge"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/endpointrecord"
)

// dashboardFor serves the dashboard's agent-endpoint answer for account and
// counts how often it is asked.
func dashboardFor(t *testing.T, account [32]byte, endpoint string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"agent_endpoint":%q,"public_key":%q}`, "https://"+endpoint, hex.EncodeToString(account[:]))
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
	return NewChallengeClient(ChallengeClientConfig{Resolver: resolver, Records: records, AllowPrivateEndpoints: true})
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
	if ep.Host != "203.0.113.9" || ep.Port != 7443 {
		t.Fatalf("want the record's endpoint, got %s:%d", ep.Host, ep.Port)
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
	// The dashboard's answer is dialed only when the chain's key for the account is known: the list lists no key for
	// it, so the account is its key, the key the dashboard names here.
	client.SetSigningKeys(blockchainbridge.LiveList{Head: 1})
	ep, err := client.endpointFor(context.Background(), providerIDHex(account), &account, true)
	if err != nil {
		t.Fatal(err)
	}
	if ep.Host != "198.51.100.1" || dashboardHits.Load() != 1 {
		t.Fatalf("want the dashboard's endpoint once, got %s after %d asks", ep.Host, dashboardHits.Load())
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

// The record a real configuration produces (the Rust vector): verified here, and
// the endpoint it carries is the address the dial uses (RR1, the whole way from
// the Agent's bytes to the address dialed, minus the live TLS hop).
func TestTheConfiguredAddressRecordGivesTheAddressTheValidatorDials(t *testing.T) {
	raw, err := os.ReadFile("testdata/endpoint_record_from_config_v1.hex")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var genesis [32]byte
	for i := range genesis {
		genesis[i] = 0x47
	}
	// The account is the record's own key: the Rust vector's key, not rrKey's.
	signed, err := endpointrecord.Verify(wire, genesis, 1_800_000_000)
	if err != nil {
		t.Fatal(err)
	}
	account := signed.ProviderPublicKey
	box := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/endpoint-records/"+hex.EncodeToString(account[:]) {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(wire)
	}))
	t.Cleanup(box.Close)
	mailbox, err := ParseMailbox(box.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewRecordReader([]Mailbox{mailbox}, genesis, false)
	reader.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	ep, source := reader.Endpoint(context.Background(), account, true)
	if source != SourceRecord || ep.Host != "provider-agent" || ep.Port != 50052 {
		t.Fatalf("the configured record must give provider-agent:50052, got %s:%d source=%v", ep.Host, ep.Port, source)
	}
	if ep.KeyPin != [32]byte{0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c} {
		t.Fatalf("the pin from the record must reach the endpoint, got %x", ep.KeyPin)
	}
}

// The shared vector file: every endpoint it names passes the Go grammar.
func TestTheSharedVectorEndpointsPassTheGoGrammar(t *testing.T) {
	raw, err := os.ReadFile("testdata/advertised_endpoint_vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, want, ok := strings.Cut(line, " | ")
		if !ok {
			t.Fatalf("bad vector line %q", line)
		}
		if want == "REFUSED" {
			continue
		}
		if err := ValidEndpoint(want, false); err != nil {
			t.Fatalf("the Rust form %q must pass the Go grammar: %v", want, err)
		}
		checked++
	}
	if checked < 5 {
		t.Fatalf("the vector file must name accepted endpoints, checked %d", checked)
	}
}

// RR3: a name that resolves to a private address is refused at dial.
func TestANameResolvingToAPrivateAddressIsRefusedAtDial(t *testing.T) {
	client := NewChallengeClient(ChallengeClientConfig{
		ClientCertificate: testValidatorClientCert(t),
		DialTimeout:       time.Second,
	})
	_, err := client.dial(context.Background(), AgentEndpoint{Host: "localhost", Port: 50052})
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("a name resolving to loopback must be refused at dial, got %v", err)
	}
}

// RR5: a mailbox that redirects the GET is not followed.
func TestAMailboxRedirectIsNotFollowed(t *testing.T) {
	signer := rrKey(8)
	account := accountOf(signer)
	var served atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		_, _ = w.Write(rrRecord(signer, rrGenesis, rrNow-10, "203.0.113.21:7443"))
	}))
	t.Cleanup(target.Close)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	_, source := readerAt(t, rrNow, redirecting.URL).Endpoint(context.Background(), account, true)
	// A redirect is not a record and not a 404: the mailbox did not answer (RR9b).
	if source != SourceUnanswered || served.Load() != 0 {
		t.Fatalf("a redirect must not be followed: source=%v, target asked %d times", source, served.Load())
	}
}

// RR4: a key that does not match the record's pin is redialed once with a fresh
// record; a pin that matches after the fresh read connects.
func TestAPinMismatchIsRetriedOnceWithAFreshRecord(t *testing.T) {
	_, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	harness := startTestAgentHarness(t, &fakeAgentServer{privateKey: agentPriv})
	t.Cleanup(harness.close)
	leaf, err := x509.ParseCertificate(harness.serverCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	correct := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	port := uint16(harness.listener.Addr().(*net.TCPAddr).Port)
	client := newChallengeClient(t, harness)

	var refreshes atomic.Int32
	stale := AgentEndpoint{Host: "127.0.0.1", Port: port, KeyPin: [32]byte{0x01}}
	stale.refresh = func(context.Context) (AgentEndpoint, bool) {
		refreshes.Add(1)
		return AgentEndpoint{Host: "127.0.0.1", Port: port, KeyPin: correct}, true
	}
	connection, err := client.dial(context.Background(), stale)
	if err != nil {
		t.Fatalf("the fresh record's pin must connect, got %v", err)
	}
	_ = connection.Close()
	if refreshes.Load() != 1 {
		t.Fatalf("a mismatch must trigger exactly one fresh read, got %d", refreshes.Load())
	}

	// No fresh record to try: the mismatch is a failed dial, with one read asked.
	stale.refresh = nil
	if _, err := client.dial(context.Background(), stale); err == nil {
		t.Fatal("a mismatched pin with no fresh record must not connect")
	}
}

// With the dashboard fallback off, a provider that never had a signed record is
// not dialed through the dashboard (the K6 setting).
func TestTheDashboardFallbackCanBeTurnedOff(t *testing.T) {
	signer := rrKey(9)
	account := accountOf(signer)
	var mailboxGets, dashboardHits atomic.Int32
	box := fakeMailbox(t, accountOf(rrKey(10)), rrRecord(rrKey(10), rrGenesis, rrNow-10, "203.0.113.30:7443"), &mailboxGets)
	dash := dashboardFor(t, account, "198.51.100.2:7443", &dashboardHits)
	client := clientFor(t, dash.URL, readerAt(t, rrNow, box.URL))
	client.config.NoDashboardFallback = true
	if _, err := client.endpointFor(context.Background(), providerIDHex(account), &account, true); err == nil {
		t.Fatal("with the fallback off, a provider with no record must not be resolved")
	}
	if dashboardHits.Load() != 0 {
		t.Fatalf("the dashboard must not be asked with the fallback off, asked %d times", dashboardHits.Load())
	}
}
