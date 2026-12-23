package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openinfra/network/internal/metering"
	"github.com/openinfra/network/internal/userauth"
)

func TestOnlyAnOperatorAdminCanResolveADispute(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	tenantID, tenantKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, readonlyKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorReadOnly)
	_, adminKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorAdmin)
	line := insertInvoiceLineFor(t, ctx, pool, tenantID)
	dispute, err := server.meteringService.RaiseDispute(ctx, line, metering.DisputePartyPayer, "open")
	if err != nil {
		t.Fatalf("raise: %v", err)
	}
	path := "/api/v1/operator/disputes/" + dispute.DisputeID + "/resolve"
	body := map[string]string{"outcome": "resolved_refund_payer"}

	if got := doAuthedJSONPost(t, server.Handler(), path, "", body); got.Code != http.StatusUnauthorized {
		t.Fatalf("no session: status = %d, want 401", got.Code)
	}
	if got := doAuthedJSONPost(t, server.Handler(), path, tenantKey, body); got.Code != http.StatusForbidden {
		t.Fatalf("tenant: status = %d, want 403 (body: %s)", got.Code, got.Body.String())
	}
	if got := doAuthedJSONPost(t, server.Handler(), path, readonlyKey, body); got.Code != http.StatusForbidden {
		t.Fatalf("operator_readonly: status = %d, want 403 (body: %s)", got.Code, got.Body.String())
	}
	var open int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes WHERE dispute_id=$1 AND status='open'`, dispute.DisputeID).Scan(&open); err != nil || open != 1 {
		t.Fatalf("refused callers changed the dispute: open=%d err=%v", open, err)
	}

	resolved := doAuthedJSONPost(t, server.Handler(), path, adminKey, body)
	if resolved.Code != http.StatusOK || !strings.Contains(resolved.Body.String(), "resolved_refund_payer") {
		t.Fatalf("admin: status = %d body %s, want 200 with the outcome", resolved.Code, resolved.Body.String())
	}
	if again := doAuthedJSONPost(t, server.Handler(), path, adminKey, body); again.Code != http.StatusConflict {
		t.Fatalf("closed dispute: status = %d, want 409 (body: %s)", again.Code, again.Body.String())
	}
	unknown := "/api/v1/operator/disputes/" + uuid.NewString() + "/resolve"
	if got := doAuthedJSONPost(t, server.Handler(), unknown, adminKey, body); got.Code != http.StatusNotFound {
		t.Fatalf("unknown id: status = %d, want 404 (body: %s)", got.Code, got.Body.String())
	}
	if got := doAuthedJSONPost(t, server.Handler(), "/api/v1/operator/disputes/not-a-uuid/resolve", adminKey, body); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed id: status = %d, want 400", got.Code)
	}

	var audited int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action='dispute.resolve' AND target_id=$1 AND outcome='success'`, dispute.DisputeID).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("audit rows for the resolution = %d, err=%v, want 1", audited, err)
	}
}

func TestAnUnknownOutcomeIsRefusedBeforeAnyWrite(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	tenantID, _ := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, adminKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorAdmin)
	line := insertInvoiceLineFor(t, ctx, pool, tenantID)
	dispute, err := server.meteringService.RaiseDispute(ctx, line, metering.DisputePartyPayer, "open")
	if err != nil {
		t.Fatalf("raise: %v", err)
	}
	path := "/api/v1/operator/disputes/" + dispute.DisputeID + "/resolve"
	for _, outcome := range []string{"open", "paid", ""} {
		if got := doAuthedJSONPost(t, server.Handler(), path, adminKey, map[string]string{"outcome": outcome}); got.Code != http.StatusBadRequest {
			t.Fatalf("outcome %q: status = %d, want 400 (body: %s)", outcome, got.Code, got.Body.String())
		}
	}
	var open int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes WHERE dispute_id=$1 AND status='open'`, dispute.DisputeID).Scan(&open); err != nil || open != 1 {
		t.Fatalf("a refused outcome changed the dispute: open=%d err=%v", open, err)
	}
}
