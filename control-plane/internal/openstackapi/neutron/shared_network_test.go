package neutron_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/openinfra/network/internal/userauth"
)

// TestOnlyAnOperatorMayCreateASharedNetwork checks the shared-network
// policy end to end: a tenant asking for shared=true is refused, the same
// request from an operator_admin succeeds, and a tenant can still create a
// private network.
func TestOnlyAnOperatorMayCreateASharedNetwork(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)

	tenantToken := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	status, body := doJSON(t, server.handler, "POST", "/v2.0/networks", tenantToken, map[string]any{
		"network": map[string]any{"name": "shared-by-tenant", "shared": true},
	})
	if status != http.StatusForbidden {
		t.Fatalf("tenant creating a shared network: status=%d body=%v, want 403", status, body)
	}

	status, body = doJSON(t, server.handler, "POST", "/v2.0/networks", tenantToken, map[string]any{
		"network": map[string]any{"name": "private-by-tenant", "shared": false},
	})
	if status != http.StatusCreated {
		t.Fatalf("tenant creating a private network: status=%d body=%v, want 201", status, body)
	}

	operatorToken := mintOperatorToken(t, ctx, server, projectID)
	status, body = doJSON(t, server.handler, "POST", "/v2.0/networks", operatorToken, map[string]any{
		"network": map[string]any{"name": "shared-by-operator", "shared": true},
	})
	if status != http.StatusCreated {
		t.Fatalf("operator creating a shared network: status=%d body=%v, want 201", status, body)
	}
}

// mintOperatorToken returns a project-scoped credential for a fresh
// operator_admin user, the write-capable operator role (ADR-016).
func mintOperatorToken(t *testing.T, ctx context.Context, server testServer, projectID string) string {
	t.Helper()
	user, err := server.users.CreateUser(ctx, "neutron-test-operator-"+projectID)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.users.SetRole(ctx, user.UserID, userauth.RoleOperatorAdmin); err != nil {
		t.Fatal(err)
	}
	key, err := server.users.CreateAPIKeyForProject(ctx, user.UserID, projectID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key.Raw
}

// TestReadOnlyOperatorMayNotCreateASharedNetwork pins the choice that only
// operator_admin, the write-capable operator role, gets this grant:
// operator_readonly has no write routes and must not gain one here.
func TestReadOnlyOperatorMayNotCreateASharedNetwork(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	user, err := server.users.CreateUser(ctx, "neutron-test-readonly-"+projectID)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.users.SetRole(ctx, user.UserID, userauth.RoleOperatorReadOnly); err != nil {
		t.Fatal(err)
	}
	key, err := server.users.CreateAPIKeyForProject(ctx, user.UserID, projectID, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, body := doJSON(t, server.handler, "POST", "/v2.0/networks", key.Raw, map[string]any{
		"network": map[string]any{"name": "shared-by-readonly", "shared": true},
	})
	if status != http.StatusForbidden {
		t.Fatalf("operator_readonly creating a shared network: status=%d body=%v, want 403", status, body)
	}
}
