package osauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/openstackapi/osauth"
	"github.com/openinfra/network/internal/userauth"
)

// fakeBudget allows the first allowed calls and refuses every later one,
// recording how many times it was consulted and under which key.
type fakeBudget struct {
	allowed int
	err     error
	calls   int
	keys    []string
}

func (b *fakeBudget) Allow(_ context.Context, key string) (bool, error) {
	b.calls++
	b.keys = append(b.keys, key)
	if b.err != nil {
		return false, b.err
	}
	return b.calls <= b.allowed, nil
}

func serveWithToken(t *testing.T, users osauth.TokenAuthenticator) *httptest.ResponseRecorder {
	t.Helper()
	handler := osauth.RequireToken(users, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Auth-Token", "raw-token")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestRateLimitedAuthenticatorRefusesOnceTheUserBudgetIsSpent(t *testing.T) {
	budget := &fakeBudget{allowed: 2}
	users := osauth.RateLimitedAuthenticator{
		Next:    fakeAuthenticator{user: userauth.User{UserID: "user-1", Role: userauth.RoleTenant}},
		Limiter: budget,
	}
	for i := 1; i <= 2; i++ {
		if got := serveWithToken(t, users).Code; got != http.StatusNoContent {
			t.Fatalf("request %d within budget: status=%d, want 204", i, got)
		}
	}
	if got := serveWithToken(t, users).Code; got != http.StatusTooManyRequests {
		t.Fatalf("request over budget: status=%d, want 429", got)
	}
	for _, key := range budget.keys {
		if key != "user-1" {
			t.Fatalf("budget keyed by %q, want the user ID so it is shared with gRPC and the dashboard", key)
		}
	}
}

func TestRateLimitedAuthenticatorDoesNotSpendBudgetOnAnInvalidToken(t *testing.T) {
	budget := &fakeBudget{allowed: 1}
	users := osauth.RateLimitedAuthenticator{
		Next:    fakeAuthenticator{err: errors.New("unknown token")},
		Limiter: budget,
	}
	if got := serveWithToken(t, users).Code; got != http.StatusUnauthorized {
		t.Fatalf("invalid token: status=%d, want 401", got)
	}
	if budget.calls != 0 {
		t.Fatalf("limiter consulted %d times for a token that never verified", budget.calls)
	}
}

func TestRateLimitedAuthenticatorFailsClosedWhenTheLimiterIsDown(t *testing.T) {
	users := osauth.RateLimitedAuthenticator{
		Next:    fakeAuthenticator{user: userauth.User{UserID: "user-1"}},
		Limiter: &fakeBudget{err: errors.New("redis unreachable")},
	}
	if got := serveWithToken(t, users).Code; got != http.StatusServiceUnavailable {
		t.Fatalf("limiter error: status=%d, want 503 (fail closed)", got)
	}
}

func TestRequireOperatorAdminAllowsOnlyTheWriteCapableOperatorRole(t *testing.T) {
	cases := []struct {
		role string
		want bool
	}{
		{userauth.RoleTenant, false},
		{userauth.RoleOperatorReadOnly, false},
		{userauth.RoleOperatorAdmin, true},
	}
	for _, tc := range cases {
		handler := osauth.RequireToken(fakeAuthenticator{user: userauth.User{UserID: "u", Role: tc.role}}, func(w http.ResponseWriter, r *http.Request) {
			if osauth.RequireOperatorAdmin(w, r, "operators only") {
				w.WriteHeader(http.StatusNoContent)
			}
		})
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Header.Set("X-Auth-Token", "raw-token")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		got := recorder.Code == http.StatusNoContent
		if got != tc.want {
			t.Fatalf("role %s: allowed=%v (status %d), want %v", tc.role, got, recorder.Code, tc.want)
		}
		if !tc.want && recorder.Code != http.StatusForbidden {
			t.Fatalf("role %s: status=%d, want 403", tc.role, recorder.Code)
		}
	}
}
