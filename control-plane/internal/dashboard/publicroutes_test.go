package dashboard

import (
	"context"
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
	server := &Server{now: time.Now, limiter: limiter}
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
