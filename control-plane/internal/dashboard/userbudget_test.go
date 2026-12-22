package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/openstackapi/osauth"
	"github.com/openinfra/network/internal/userauth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// userBudget allows the first allowed calls and refuses the rest, and
// records every key it was asked about.
type userBudget struct {
	allowed int
	calls   int
	keys    []string
}

func (b *userBudget) Allow(_ context.Context, key string) (bool, error) {
	b.calls++
	b.keys = append(b.keys, key)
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

// TestOneUserBudgetIsSharedAcrossDashboardOpenStackAndGRPC checks that the
// three surfaces draw on one per-user budget, keyed by the same user ID. A
// single shared limiter with a limit of 3 must admit one call from each
// surface and then refuse the fourth on every surface.
func TestOneUserBudgetIsSharedAcrossDashboardOpenStackAndGRPC(t *testing.T) {
	ctx, server, _ := newAuthTestServer(t)
	rawKey := issueSessionKey(t, server, userauth.RoleTenant)
	user, err := server.users.Authenticate(ctx, userauth.HashAPIKey(rawKey))
	if err != nil {
		t.Fatal(err)
	}
	budget := &userBudget{allowed: 3}
	server.WithUserLimiter(budget)

	dashboardHandler := server.requireRole(userauth.RoleTenant, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	dashboardCall := func() int {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/my/workloads", nil)
		request.Header.Set("Authorization", "Bearer "+rawKey)
		recorder := httptest.NewRecorder()
		dashboardHandler.ServeHTTP(recorder, request)
		return recorder.Code
	}

	openstack, ok := server.users.(osauth.TokenAuthenticator)
	if !ok {
		t.Fatal("the user repository must authenticate OpenStack tokens")
	}
	openstackLimited := osauth.RateLimitedAuthenticator{Next: openstack, Limiter: budget}
	openstackCall := func() error {
		_, _, err := openstackLimited.AuthenticateScoped(ctx, userauth.HashAPIKey(rawKey))
		return err
	}

	grpcInterceptor := userauth.NewUnaryInterceptor(server.users, budget)
	grpcCall := func() error {
		grpcCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+rawKey))
		_, err := grpcInterceptor(grpcCtx, nil, &grpc.UnaryServerInfo{FullMethod: "/openinfra.controlplane.v1.ControlPlaneService/GetWorkload"},
			func(context.Context, any) (any, error) { return nil, nil })
		return err
	}

	if got := dashboardCall(); got != http.StatusOK {
		t.Fatalf("dashboard call 1: status=%d, want 200", got)
	}
	if err := openstackCall(); err != nil {
		t.Fatalf("openstack call 2: %v", err)
	}
	if err := grpcCall(); err != nil {
		t.Fatalf("grpc call 3: %v", err)
	}
	if got := dashboardCall(); got != http.StatusTooManyRequests {
		t.Fatalf("dashboard call 4 after three shared calls: status=%d, want 429", got)
	}
	if err := openstackCall(); err == nil {
		t.Fatal("openstack call 4 admitted after the shared budget was spent")
	}
	if err := grpcCall(); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("grpc call 4: code=%s, want ResourceExhausted", status.Code(err))
	}
	for _, key := range budget.keys {
		if key != user.UserID {
			t.Fatalf("budget keyed by %q, want the user ID %q on every surface", key, user.UserID)
		}
	}
}
