package networkvalidator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"
)

// limitedDashboard answers like the dashboard does: limit lookups per minute of
// the test's clock, 404 for a provider it does not know.
type limitedDashboard struct {
	now     time.Time
	limit   int
	opened  time.Time
	count   int
	known   string
	egress  int
	port    int
	lookups int
}

func (d *limitedDashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.lookups++
	if d.now.Sub(d.opened) >= time.Minute {
		d.opened, d.count = d.now, 0
	}
	d.count++
	switch {
	case d.count > d.limit:
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	case path.Base(r.URL.Path) != d.known:
		http.NotFound(w, r)
	default:
		fmt.Fprintf(w, `{"agent_endpoint":"https://agent:%d","public_key":"%s","bandwidth_ingress_mbps":100,"bandwidth_egress_mbps":%d}`,
			d.port, strings.Repeat("ab", 32), d.egress)
	}
}

func newLimitedDashboard(t *testing.T) (*limitedDashboard, *EndpointResolver) {
	t.Helper()
	dashboard := &limitedDashboard{now: time.Unix(1_800_000_000, 0), limit: 10, known: "live", egress: 100, port: 50051}
	server := httptest.NewServer(dashboard)
	t.Cleanup(server.Close)
	resolver, err := NewEndpointResolver(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resolver.now = func() time.Time { return dashboard.now }
	return dashboard, resolver
}

// Six registered providers that left the Control Plane, listed before the one
// that is there: every dimension of that one is still resolved in the round.
func TestDepartedProvidersDoNotUseUpTheLookupsOfALiveOne(t *testing.T) {
	dashboard, resolver := newLimitedDashboard(t)
	for round := 0; round < 5; round++ {
		for i := 0; i < 6; i++ {
			for range Dimensions {
				if _, err := resolver.Resolve(context.Background(), fmt.Sprintf("departed-%d", i)); err == nil {
					t.Fatal("a departed provider was resolved")
				}
			}
		}
		for range Dimensions {
			if _, err := resolver.Resolve(context.Background(), "live"); err != nil {
				t.Fatalf("round %d: the live provider: %v", round, err)
			}
		}
		dashboard.now = dashboard.now.Add(5 * time.Minute)
	}
}

func TestEveryAnswerAboutAProviderIsKept(t *testing.T) {
	dashboard, resolver := newLimitedDashboard(t)
	ask := func(provider string, want int) {
		t.Helper()
		before := dashboard.lookups
		_, _ = resolver.Resolve(context.Background(), provider)
		if got := dashboard.lookups - before; got != want {
			t.Fatalf("%s: %d lookups, want %d", provider, got, want)
		}
	}

	ask("live", 1)
	ask("live", 0)
	dashboard.now = dashboard.now.Add(endpointHold)
	ask("live", 1)

	ask("departed", 1)
	dashboard.now = dashboard.now.Add(noEndpointHold - time.Second)
	ask("departed", 0)
	dashboard.now = dashboard.now.Add(time.Second)
	ask("departed", 1)

	// An address the validator refuses, or no declared bandwidth yet.
	dashboard.port = 0
	ask("live", 1)
	ask("live", 0)
	dashboard.now = dashboard.now.Add(endpointHold)
	dashboard.port, dashboard.egress = 50051, 0
	ask("live", 1)
	ask("live", 0)
	if len(resolver.answers) != 2 {
		t.Fatalf("%d answers held, want the two that have not expired", len(resolver.answers))
	}

	// A refusal by the rate limit says nothing about the provider.
	dashboard.limit = 0
	ask("other", 1)
	dashboard.limit = 100
	ask("other", 1)
	ask("other", 0)
}
