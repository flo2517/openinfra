package dashboard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

// waitUntil polls cond for up to five seconds.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A visitor who has already hung up does not break the build: the build runs
// on a context that outlives the visitor, and its page is cached for the next
// visitor, who gets it without another build.
func TestAnOverviewBuildOutlivesItsVisitor(t *testing.T) {
	var builds atomic.Int32
	server := &Server{now: time.Now, buildOverview: func(ctx context.Context, _ overviewPagination) (Overview, error) {
		builds.Add(1)
		if err := ctx.Err(); err != nil {
			return Overview{}, err
		}
		return Overview{ProvidersTotal: 7}, nil
	}}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	first := httptest.NewRecorder()
	server.overview(first, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil).WithContext(gone))
	if first.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 although the visitor had hung up", first.Code)
	}
	second := httptest.NewRecorder()
	server.overview(second, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if second.Code != http.StatusOK || builds.Load() != 1 {
		t.Fatalf("second visitor: status %d, builds %d; want 200 from the cache after one build", second.Code, builds.Load())
	}
}

// Many visitors at once share one build of a page. None of them starts its
// own, and each gets the same answer.
func TestManyVisitorsAtOnceShareOneBuild(t *testing.T) {
	gate := make(chan struct{})
	var builds atomic.Int32
	server := &Server{now: time.Now, buildOverview: func(_ context.Context, _ overviewPagination) (Overview, error) {
		builds.Add(1)
		<-gate
		return Overview{ProvidersTotal: 3}, nil
	}}
	const visitors = 200
	codes := make(chan int, visitors)
	var wg sync.WaitGroup
	for i := 0; i < visitors; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recorder := httptest.NewRecorder()
			server.overview(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
			codes <- recorder.Code
		}()
	}
	waitUntil(t, "the one build to start", func() bool { return builds.Load() >= 1 })
	close(gate)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusOK {
			t.Fatalf("a visitor got %d, want 200", code)
		}
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("builds = %d, want 1 shared by all visitors", got)
	}
}

// When the builds are full, a new page gets a slightly older cached page if
// one exists, and otherwise a 503 with a retry delay. A cached page older than
// the stale limit is not served.
func TestAFullBuildSetAnswersWithAStalePageOrRetryLater(t *testing.T) {
	gate := make(chan struct{})
	var running atomic.Int32
	server := &Server{now: time.Now, buildOverview: func(_ context.Context, _ overviewPagination) (Overview, error) {
		running.Add(1)
		<-gate
		return Overview{}, nil
	}}
	var wg sync.WaitGroup
	for i := 1; i <= overviewMaxBuilds; i++ {
		wg.Add(1)
		go func(limit int) {
			defer wg.Done()
			request := httptest.NewRequest(http.MethodGet, "/api/v1/overview?providers_limit="+strconv.Itoa(limit), nil)
			server.overview(httptest.NewRecorder(), request)
		}(i)
	}
	waitUntil(t, "every build slot to be taken", func() bool { return running.Load() == overviewMaxBuilds })

	fresh := httptest.NewRecorder()
	server.overview(fresh, httptest.NewRequest(http.MethodGet, "/api/v1/overview?providers_limit=50", nil))
	if fresh.Code != http.StatusServiceUnavailable || fresh.Header().Get("Retry-After") == "" {
		t.Fatalf("full builds: status %d, Retry-After %q; want 503 with a retry delay", fresh.Code, fresh.Header().Get("Retry-After"))
	}

	stalePage := overviewPagination{ProvidersLimit: 60}
	server.overviews.put(server.now().Add(-10*time.Second), stalePage, Overview{ProvidersTotal: 9})
	slightly := httptest.NewRecorder()
	server.overview(slightly, httptest.NewRequest(http.MethodGet, "/api/v1/overview?providers_limit=60", nil))
	if slightly.Code != http.StatusOK || !strings.Contains(slightly.Body.String(), `"providers_total":9`) {
		t.Fatalf("full builds with a slightly older page: status %d, body %s; want that page", slightly.Code, slightly.Body.String())
	}

	tooOld := overviewPagination{ProvidersLimit: 70}
	server.overviews.put(server.now().Add(-overviewStaleTime-time.Second), tooOld, Overview{ProvidersTotal: 4})
	refused := httptest.NewRecorder()
	server.overview(refused, httptest.NewRequest(http.MethodGet, "/api/v1/overview?providers_limit=70", nil))
	if refused.Code != http.StatusServiceUnavailable {
		t.Fatalf("a page older than the stale limit: status %d, want 503", refused.Code)
	}

	close(gate)
	wg.Wait()
}

// A build that panics frees its page and its slot. A later visitor gets a fresh
// build, and the builds in progress are back to zero.
func TestAPanickingBuildFreesItsPageAndSlot(t *testing.T) {
	var calls atomic.Int32
	server := &Server{now: time.Now, buildOverview: func(_ context.Context, _ overviewPagination) (Overview, error) {
		if calls.Add(1) == 1 {
			panic("build failed")
		}
		return Overview{ProvidersTotal: 5}, nil
	}}
	func() {
		defer func() { _ = recover() }()
		server.overview(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	}()
	server.overviewBuilds.mu.Lock()
	running, inflight := server.overviewBuilds.running, len(server.overviewBuilds.inflight)
	server.overviewBuilds.mu.Unlock()
	if running != 0 || inflight != 0 {
		t.Fatalf("after a panic: %d builds running, %d in flight; want 0 and 0", running, inflight)
	}
	recorder := httptest.NewRecorder()
	server.overview(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"providers_total":5`) {
		t.Fatalf("the next visitor: status %d, body %s; want a fresh build", recorder.Code, recorder.Body.String())
	}
}
