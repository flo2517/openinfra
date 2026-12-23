package dashboard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/clientaddr"
)

type recordingLimiter struct {
	allow bool
	keys  []string
}

func (l *recordingLimiter) Allow(_ context.Context, key string) (bool, error) {
	l.keys = append(l.keys, key)
	return l.allow, nil
}

func clientRequest(remote, forwarded string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	request.RemoteAddr = remote
	if forwarded != "" {
		request.Header.Set("X-Forwarded-For", forwarded)
	}
	return request
}

func TestTheClientLimitIgnoresForwardedAddressesByDefault(t *testing.T) {
	limiter := &recordingLimiter{allow: true}
	server := &Server{now: time.Now, limiter: limiter}
	request := clientRequest("198.51.100.4:5555", "203.0.113.9")
	server.allowRate(request.Context(), httptest.NewRecorder(), request, "auth-login")
	if len(limiter.keys) != 1 || limiter.keys[0] != "auth-login:198.51.100.4" {
		t.Fatalf("limit keys = %v, want the peer address only", limiter.keys)
	}
}

func TestTheClientLimitFollowsAConfiguredProxy(t *testing.T) {
	trusted, err := clientaddr.Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	limiter := &recordingLimiter{allow: true}
	server := (&Server{now: time.Now, limiter: limiter}).WithTrustedProxies(trusted)
	request := clientRequest("10.1.2.3:4000", "203.0.113.9")
	server.allowRate(request.Context(), httptest.NewRecorder(), request, "auth-login")
	if len(limiter.keys) != 1 || limiter.keys[0] != "auth-login:203.0.113.9" {
		t.Fatalf("limit keys = %v, want the forwarded client", limiter.keys)
	}
}

// The overview is public: a caller over its limit gets 429 before any storage
// or chain read, so a nil pool proves the limit runs first.
func TestTheOverviewIsRateLimitedBeforeItReadsAnything(t *testing.T) {
	limiter := &recordingLimiter{allow: false}
	server := &Server{now: time.Now, overviewLimiter: limiter}
	recorder := httptest.NewRecorder()
	server.overview(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", recorder.Code)
	}
}

// The overview cache reuses one page inside its window, rebuilds it after the
// window, keeps pages apart, and stays bounded.
func TestTheOverviewCacheReusesAPageInsideItsWindow(t *testing.T) {
	var cache overviewCache
	clock := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	page := overviewPagination{ProvidersLimit: 10}
	other := overviewPagination{ProvidersLimit: 20}

	if _, ok := cache.get(clock, page); ok {
		t.Fatal("an empty cache must not answer")
	}
	cache.put(clock, page, Overview{ProvidersTotal: 3})
	if got, ok := cache.get(clock.Add(overviewCacheTime-time.Millisecond), page); !ok || got.ProvidersTotal != 3 {
		t.Fatalf("inside the window: %+v, %v, want the cached page", got, ok)
	}
	if _, ok := cache.get(clock.Add(overviewCacheTime), page); ok {
		t.Fatal("at the end of the window the page must be rebuilt")
	}
	if _, ok := cache.get(clock, other); ok {
		t.Fatal("a different page must not reuse this one")
	}
	for i := 0; i <= overviewCacheLimit; i++ {
		cache.put(clock, overviewPagination{ProvidersOffset: i}, Overview{})
	}
	if len(cache.entries) > overviewCacheLimit {
		t.Fatalf("cache holds %d entries, want at most %d", len(cache.entries), overviewCacheLimit)
	}
}

// countingLimiter allows up to limit calls per key and can be made to fail.
type countingLimiter struct {
	limit int
	fail  bool
	calls map[string]int
}

func (l *countingLimiter) Allow(_ context.Context, key string) (bool, error) {
	if l.fail {
		return false, errors.New("limiter unavailable")
	}
	if l.calls == nil {
		l.calls = map[string]int{}
	}
	l.calls[key]++
	return l.calls[key] <= l.limit, nil
}

// A page the cache holds is served without the limiter, so a refresh of a
// cached page never costs a rebuild's budget.
func TestACachedOverviewIsServedWithoutTheLimiter(t *testing.T) {
	limiter := &countingLimiter{limit: 0}
	server := &Server{now: time.Now, overviewLimiter: limiter}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	server.overviews.put(server.now(), parseOverviewPagination(request), Overview{ProvidersTotal: 2})
	recorder := httptest.NewRecorder()
	server.overview(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 from the cache", recorder.Code)
	}
	if len(limiter.calls) != 0 {
		t.Fatalf("the limiter was consulted for a cached page: %v", limiter.calls)
	}
}

// Several consoles behind one proxy address (one office, one home) share the
// overview budget, which is large enough for normal use: twelve refreshes from
// two consoles, each refreshing every ten seconds, all pass.
func TestTwoConsolesBehindOneProxyAddressStayWithinTheOverviewBudget(t *testing.T) {
	trusted, err := clientaddr.Parse("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	limiter := &countingLimiter{limit: 120}
	server := (&Server{now: time.Now, overviewLimiter: limiter}).WithTrustedProxies(trusted)
	for i := 0; i < 12; i++ {
		for _, client := range []string{"203.0.113.9", "203.0.113.10"} {
			request := clientRequest("10.0.0.1:443", client)
			if !server.allowOverviewBuild(httptest.NewRecorder(), request) {
				t.Fatalf("refresh %d from %s was refused", i, client)
			}
		}
	}
	if limiter.calls["overview:203.0.113.9"] != 12 || limiter.calls["overview:203.0.113.10"] != 12 {
		t.Fatalf("limit keys = %v, want each client counted separately", limiter.calls)
	}
}

// Over its budget, a client is refused with 429 and not served a rebuild.
func TestAClientOverTheOverviewBudgetIsRefused(t *testing.T) {
	server := &Server{now: time.Now, overviewLimiter: &countingLimiter{limit: 1}}
	request := clientRequest("198.51.100.4:5555", "")
	if !server.allowOverviewBuild(httptest.NewRecorder(), request) {
		t.Fatal("the first build within budget was refused")
	}
	recorder := httptest.NewRecorder()
	if server.allowOverviewBuild(recorder, request) {
		t.Fatal("a build over budget was allowed")
	}
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", recorder.Code)
	}
}

// A limiter outage does not blank the public page: the build goes on.
func TestAnOverviewLimiterOutageStillBuildsThePage(t *testing.T) {
	server := &Server{now: time.Now, overviewLimiter: &countingLimiter{fail: true}}
	recorder := httptest.NewRecorder()
	if !server.allowOverviewBuild(recorder, clientRequest("198.51.100.4:5555", "")) {
		t.Fatal("a limiter error refused the page")
	}
	if recorder.Code != http.StatusOK && recorder.Code != 0 {
		t.Fatalf("status = %d, want no answer written", recorder.Code)
	}
}
