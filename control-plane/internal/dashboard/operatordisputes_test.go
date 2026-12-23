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
	adminID, adminKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorAdmin)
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
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action='dispute.resolve_refund_payer' AND target_id=$1 AND outcome='success'`, dispute.DisputeID).Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("audit rows for the resolution = %d, err=%v, want 1", audited, err)
	}
	var resolver string
	if err := pool.QueryRow(ctx, `SELECT resolved_by::text FROM metering_disputes WHERE dispute_id=$1`, dispute.DisputeID).Scan(&resolver); err != nil || resolver != adminID {
		t.Fatalf("resolved_by = %q, err=%v, want the admin %s", resolver, err, adminID)
	}
}

func TestAScopedAdminCannotDecideADispute(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	tenantID, _ := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	scopedAdmin := scopedKeyFor(t, server, pool, userauth.RoleOperatorAdmin)
	line := insertInvoiceLineFor(t, ctx, pool, tenantID)
	dispute, err := server.meteringService.RaiseDispute(ctx, line, metering.DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/operator/disputes/" + dispute.DisputeID + "/resolve"
	if got := doAuthedJSONPost(t, server.Handler(), path, scopedAdmin, map[string]string{"outcome": "resolved_refund_payer"}); got.Code != http.StatusForbidden {
		t.Fatalf("scoped admin: status = %d, want 403 (body: %s)", got.Code, got.Body.String())
	}
	var open int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes WHERE dispute_id=$1 AND status='open'`, dispute.DisputeID).Scan(&open); err != nil || open != 1 {
		t.Fatalf("the refused scoped admin changed the dispute: open=%d err=%v", open, err)
	}
}

func TestAnAdminCannotDecideADisputeOnTheirOwnLine(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	adminID, adminKey := issueSessionKeyForUser(t, server, userauth.RoleOperatorAdmin)
	line := insertInvoiceLineFor(t, ctx, pool, adminID)
	dispute, err := server.meteringService.RaiseDispute(ctx, line, metering.DisputePartyPayer, "open")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/operator/disputes/" + dispute.DisputeID + "/resolve"
	if got := doAuthedJSONPost(t, server.Handler(), path, adminKey, map[string]string{"outcome": "resolved_pay_provider"}); got.Code != http.StatusForbidden {
		t.Fatalf("admin on their own line: status = %d, want 403 (body: %s)", got.Code, got.Body.String())
	}
	var open int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM metering_disputes WHERE dispute_id=$1 AND status='open'`, dispute.DisputeID).Scan(&open); err != nil || open != 1 {
		t.Fatalf("the admin changed their own dispute: open=%d err=%v", open, err)
	}
	var denied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action='dispute.resolve_pay_provider' AND target_id=$1 AND outcome='denied'`, dispute.DisputeID).Scan(&denied); err != nil || denied != 1 {
		t.Fatalf("denied audit rows = %d, err=%v, want 1", denied, err)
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
