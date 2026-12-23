package networkvalidator

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/pki"
)

// The Agent's reader runs the same cases (agent-cli's network_mailboxes.rs).
func TestThePublishedListIsReadAsTheSharedCasesSay(t *testing.T) {
	raw, err := os.ReadFile("testdata/network-mailboxes.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Accepted []struct {
			Name    string
			List    json.RawMessage
			Parties int
			Hash    string
		}
		Refused []struct {
			Name string
			List json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Accepted) == 0 || len(cases.Refused) == 0 {
		t.Fatal("no cases")
	}
	for _, tc := range cases.Accepted {
		list, err := ParseNetworkMailboxes(tc.List)
		if err != nil {
			t.Errorf("%s: %v", tc.Name, err)
			continue
		}
		if parties := DistinctParties(list.Mailboxes); parties != tc.Parties {
			t.Errorf("%s: %d parties, want %d", tc.Name, parties, tc.Parties)
		}
		if got := hex.EncodeToString(list.Hash[:]); got != tc.Hash {
			t.Errorf("%s: hash %s, want %s", tc.Name, got, tc.Hash)
		}
	}
	for _, tc := range cases.Refused {
		if _, err := ParseNetworkMailboxes(tc.List); err == nil {
			t.Errorf("%s: accepted", tc.Name)
		}
	}
}

func TestTheListIsReadFromTheChainSpecFile(t *testing.T) {
	ca, err := json.Marshal(string(newTestAuthority(t, 44).pem()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, spec string
		published  bool
		fails      bool
	}{
		{"a list", `{"genesis":{},"properties":{"endpointMailboxes":[{"url":"https://a.example","operator":"A","ca":` + string(ca) + `}]}}`, true, false},
		{"no list", `{"genesis":{},"properties":{"tokenSymbol":"OINF"}}`, false, false},
		{"no properties", `{"genesis":{}}`, false, false},
		{"a bad list", `{"genesis":{},"properties":{"endpointMailboxes":[]}}`, false, true},
		{"not a chain spec", `{"properties":{}}`, false, true},
		{"not JSON", `spec`, false, true},
	} {
		path := filepath.Join(t.TempDir(), "spec.json")
		if err := os.WriteFile(path, []byte(tc.spec), 0o600); err != nil {
			t.Fatal(err)
		}
		list, err := NetworkMailboxesFromSpec(path)
		if (err != nil) != tc.fails || (list != nil) != tc.published {
			t.Errorf("%s: list %v, error %v", tc.name, list, err)
		}
	}
}

// tlsMailbox answers 404 for every provider, with a certificate for name.
func tlsMailbox(t *testing.T, authority testAuthority, address string) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{Certificates: []tls.Certificate{authority.issue(t, rrKey(45), address)}, CurvePreferences: pki.CurvePreferences()}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// HT2: an authority vouches for its own mailbox only, and "no record" needs two
// mailboxes that one party cannot answer for.
func TestNoRecordNeedsTwoPartiesEachVerifiedByItsOwnAuthority(t *testing.T) {
	first, second := newTestAuthority(t, 46), newTestAuthority(t, 47)
	for _, tc := range []struct {
		name       string
		servedBy   testAuthority // who really signed the second mailbox's certificate
		trusted    testAuthority // who the second entry names
		sharedHost bool
		operator   string
		want       EndpointSource
	}{
		{"two parties", second, second, false, "B", SourceNone},
		{"the first authority signs for the second mailbox", first, second, false, "B", SourceUnanswered},
		{"one authority for both", first, first, false, "B", SourceUnanswered},
		{"one operator for both", second, second, false, "A", SourceUnanswered},
		{"one host for both", second, second, true, "B", SourceUnanswered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mailboxes []Mailbox
			for index, one := range []struct {
				served, trusted testAuthority
				operator        string
			}{{first, first, "A"}, {tc.servedBy, tc.trusted, tc.operator}} {
				server := tlsMailbox(t, one.served, "127.0.0.1")
				address := server.URL
				if index == 1 && !tc.sharedHost {
					// The same loopback server under a second host name.
					address = "https://[::ffff:127.0.0.1]:" + server.URL[len("https://127.0.0.1:"):]
				}
				mailbox, err := ParseMailbox(address, false)
				if err != nil {
					t.Fatal(err)
				}
				if err := mailbox.TrustCAs(one.trusted.pem()); err != nil {
					t.Fatal(err)
				}
				mailbox.operator = one.operator
				mailboxes = append(mailboxes, mailbox)
			}
			reader := NewRecordReader(mailboxes, rrGenesis, false)
			if _, source := reader.Endpoint(context.Background(), accountOf(rrKey(48)), true); source != tc.want {
				t.Fatalf("source = %v, want %v", source, tc.want)
			}
		})
	}
}

func TestAnOperatorsOwnListTakesOneCAFilePerMailbox(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, seed byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, newTestAuthority(t, seed).pem(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b := write("a.pem", 49), write("b.pem", 50)
	const urls = "https://a.example, https://b.example"
	for _, tc := range []struct {
		name, urls, files string
		parties           int
		fails             bool
	}{
		{"one file each", urls, a + "," + b, 2, false},
		{"one file for both", urls, a, 1, false},
		{"no file", urls, "", 0, true},
		{"too few files", urls + ",https://c.example", a + "," + b, 0, true},
		{"a missing file", urls, a + "," + filepath.Join(dir, "none"), 0, true},
	} {
		mailboxes, err := ConfiguredMailboxes(tc.urls, tc.files, false)
		if (err != nil) != tc.fails || DistinctParties(mailboxes) != tc.parties {
			t.Errorf("%s: %d parties, error %v", tc.name, DistinctParties(mailboxes), err)
		}
	}
	own, err := ConfiguredMailboxes("https://A.example:443/", a, false)
	if err != nil {
		t.Fatal(err)
	}
	published, err := ConfiguredMailboxes(urls, a, false)
	if err != nil {
		t.Fatal(err)
	}
	if !SharesAMailbox(own, published) || SharesAMailbox(own, published[1:]) {
		t.Fatal("a mailbox is the same whatever its spelling")
	}
}

// RR17: A and C are one party through B. They stay one when B falls silent.
func TestASilentMailboxStillTiesTheTwoItLinks(t *testing.T) {
	shared, own := newTestAuthority(t, 51), newTestAuthority(t, 52)
	entry := func(url, operator string, authority testAuthority) Mailbox {
		mailbox, err := ParseMailbox(url, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := mailbox.TrustCAs(authority.pem()); err != nil {
			t.Fatal(err)
		}
		mailbox.operator = operator
		return mailbox
	}
	a := entry("https://a.example", "One", own)
	b := entry("https://b.example", "One", shared)
	c := entry("https://c.example", "Two", shared)
	now := time.Unix(int64(rrNow), 0)
	verdict := func(mailboxes ...Mailbox) EndpointSource {
		reader := NewRecordReader(mailboxes, rrGenesis, false)
		reader.since = now.Add(-time.Hour)
		outcomes := make([]mailboxOutcome, len(mailboxes))
		for i := range outcomes {
			outcomes[i] = outcomeMissing
			reader.answeredAt[i] = now
		}
		if len(mailboxes) == 3 {
			// The one in the middle has never answered.
			outcomes[1] = outcomeFailed
			delete(reader.answeredAt, 1)
		}
		_, source := reader.verdict(outcomes, now)
		return source
	}
	if got := verdict(a, b, c); got != SourceUnanswered {
		t.Fatalf("with the linking mailbox silent: %v, want no verdict", got)
	}
	if got := verdict(a, c); got != SourceNone {
		t.Fatalf("two unlinked mailboxes: %v, want no record", got)
	}
}
