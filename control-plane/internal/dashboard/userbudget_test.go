package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/userauth"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// userBudget allows the first allowed calls and refuses the rest.
type userBudget struct {
	allowed int
	calls   int
}

func (b *userBudget) Allow(context.Context, string) (bool, error) {
	b.calls++
	return b.calls <= b.allowed, nil
}

func TestRequireRoleRefusesOnceTheUserBudgetIsSpent(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	rawKey := issueSessionKey(t, server, userauth.RoleTenant)
	budget := &userBudget{allowed: 1}
	server.WithUserLimiter(budget)

	ran := 0
	handler := server.requireRole(userauth.RoleTenant, func(w http.ResponseWriter, r *http.Request) {
		ran++
		w.WriteHeader(http.StatusOK)
	})
	serve := func() int {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/my/workloads", nil)
		request.Header.Set("Authorization", "Bearer "+rawKey)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder.Code
	}

	if got := serve(); got != http.StatusOK {
		t.Fatalf("request within budget: status=%d, want 200", got)
	}
	if got := serve(); got != http.StatusTooManyRequests {
		t.Fatalf("request over budget: status=%d, want 429", got)
	}
	if ran != 1 {
		t.Fatalf("wrapped handler ran %d times, want 1: a refused request must not reach it", ran)
	}
}

func TestRequireRoleDoesNotSpendTheBudgetOnAnUnauthenticatedCaller(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	budget := &userBudget{allowed: 0}
	server.WithUserLimiter(budget)
	handler := server.requireRole(userauth.RoleTenant, func(http.ResponseWriter, *http.Request) {
		t.Fatal("the wrapped handler must not run for an unauthenticated caller")
	})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/my/workloads", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", recorder.Code)
	}
	if budget.calls != 0 {
		t.Fatalf("budget consulted %d times for an unauthenticated caller", budget.calls)
	}
}

func TestSubmitWorkloadErrorMapsTheQuotaToTooManyRequests(t *testing.T) {
	code, message := submitWorkloadError(status.Error(codes.ResourceExhausted, "workload quota exceeded: owner already has 16 active workloads (limit 16)"))
	if code != http.StatusTooManyRequests {
		t.Fatalf("quota refusal: status=%d, want 429", code)
	}
	if message == "" {
		t.Fatal("quota refusal must carry a message the tenant can act on")
	}
}
