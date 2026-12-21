package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/projects"
	"github.com/openinfra/network/internal/userauth"
)

// issueWithBearer calls POST /api/v1/auth/api-keys with raw as the bearer
// credential and returns the recorded response.
func issueWithBearer(t *testing.T, server *Server, raw string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-keys", nil)
	request.Header.Set("Authorization", "Bearer "+raw)
	request.RemoteAddr = "203.0.113.1:12345"
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

// TestIssueAPIKeyRefusesAProjectScopedCredential checks that a short-lived,
// project-scoped credential cannot mint a long-lived key, and that the
// attempt is audited as denied.
func TestIssueAPIKeyRefusesAProjectScopedCredential(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	user, err := server.users.CreateUser(ctx, "scoped-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	project, err := projects.NewPostgresRepository(pool).CreateProject(ctx, "scope-"+uuid.NewString(), "")
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	scoped, err := server.users.CreateAPIKeyForProject(ctx, user.UserID, project.ProjectID, &expires)
	if err != nil {
		t.Fatal(err)
	}

	recorder := issueWithBearer(t, server, scoped.Raw)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("project-scoped credential issuing a long-lived key: status=%d body=%s, want 403", recorder.Code, recorder.Body.String())
	}

	var longLived int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE user_id=$1 AND expires_at IS NULL`, user.UserID).Scan(&longLived); err != nil {
		t.Fatal(err)
	}
	if longLived != 0 {
		t.Fatalf("a long-lived key was stored for a refused request: %d rows", longLived)
	}

	var denied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE actor_user_id=$1 AND action='api_key.issue' AND outcome='denied'`, user.UserID).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied != 1 {
		t.Fatalf("denied audit rows=%d, want 1", denied)
	}
}

// TestIssueAPIKeyAuditsASuccessfulIssuance checks that an unscoped session
// still gets a long-lived key, and that the issuance is audited with the
// new key's ID as its target.
func TestIssueAPIKeyAuditsASuccessfulIssuance(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	user, err := server.users.CreateUser(ctx, "unscoped-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	session, err := server.users.CreateAPIKey(ctx, user.UserID)
	if err != nil {
		t.Fatal(err)
	}

	recorder := issueWithBearer(t, server, session.Raw)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unscoped session issuing a long-lived key: status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	var issued struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	var audited int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE actor_user_id=$1 AND action='api_key.issue' AND outcome='success' AND target_type='api_key' AND target_id=$2`, user.UserID, issued.KeyID).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if audited != 1 {
		t.Fatalf("success audit rows for the issued key=%d, want 1", audited)
	}
	// The key that the refusal test depends on must be an unscoped one.
	if _, projectID, err := server.users.AuthenticateScoped(ctx, userauth.HashAPIKey(session.Raw)); err != nil || projectID != nil {
		t.Fatalf("test fixture: session should be unscoped, projectID=%v err=%v", projectID, err)
	}
}
