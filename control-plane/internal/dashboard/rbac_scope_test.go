package dashboard

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/projects"
	"github.com/openinfra/network/internal/userauth"
)

// scopedKeyFor mints a project-scoped key for a user with the given role.
func scopedKeyFor(t *testing.T, server *Server, pool *pgxpool.Pool, role string) string {
	t.Helper()
	ctx := t.Context()
	user, err := server.users.CreateUser(ctx, "scoped-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if role != userauth.RoleTenant {
		if err := server.users.SetRole(ctx, user.UserID, role); err != nil {
			t.Fatal(err)
		}
	}
	project, err := projects.NewPostgresRepository(pool).CreateProject(ctx, "scope-"+uuid.NewString(), "")
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	key, err := server.users.CreateAPIKeyForProject(ctx, user.UserID, project.ProjectID, &expires)
	if err != nil {
		t.Fatal(err)
	}
	return key.Raw
}

func TestAProjectScopedCredentialDoesNotOpenOperatorRoutes(t *testing.T) {
	_, server, pool := newAuthTestServer(t)
	called := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}
	admin := server.requireRole(userauth.RoleOperatorAdmin, handler)
	readOnly := server.requireRole(userauth.RoleOperatorReadOnly, handler)
	tenant := server.requireRole(userauth.RoleTenant, handler)

	scopedAdmin := scopedKeyFor(t, server, pool, userauth.RoleOperatorAdmin)
	scopedReadOnly := scopedKeyFor(t, server, pool, userauth.RoleOperatorReadOnly)
	scopedTenant := scopedKeyFor(t, server, pool, userauth.RoleTenant)

	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		key     string
	}{
		"scoped admin on an admin route":        {admin, scopedAdmin},
		"scoped read-only on a read-only route": {readOnly, scopedReadOnly},
		"scoped tenant on a tenant route":       {tenant, scopedTenant},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/x", nil)
		request.Header.Set("Authorization", "Bearer "+tc.key)
		tc.handler(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403 (body: %s)", name, recorder.Code, recorder.Body.String())
		}
	}
	if called != 0 {
		t.Fatalf("a refused scoped credential reached the handler %d times", called)
	}

	// A scoped credential is refused on tenant routes too, and an unscoped tenant and an unscoped admin still open them.
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/x", nil)
	request.Header.Set("Authorization", "Bearer "+scopedTenant)
	tenant(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("scoped tenant on a tenant route: status = %d, want 403", recorder.Code)
	}
	_, tenantKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/x", nil)
	request.Header.Set("Authorization", "Bearer "+tenantKey)
	tenant(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unscoped tenant on a tenant route: status = %d, want 200", recorder.Code)
	}
	_, adminKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorAdmin)
	recorder = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/x", nil)
	request.Header.Set("Authorization", "Bearer "+adminKey)
	admin(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unscoped admin on an admin route: status = %d, want 200", recorder.Code)
	}
}
