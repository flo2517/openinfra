package dashboard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/metering"
	"github.com/openinfra/network/internal/userauth"
)

// insertInvoiceLineFor seeds a provider, a workload owned by consumerID, one
// evidence row and one original invoice line, the rows RecordUsage would have
// written. It returns the invoice line id.
func insertInvoiceLineFor(t *testing.T, ctx context.Context, pool *pgxpool.Pool, consumerID string) string {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	providerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at)
		VALUES ($1,$2,'1','0.1.0','',$3,0,now())`,
		providerID, []byte(publicKey), []byte("{}"),
	); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	workloadID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state, provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','RUNNING',$6,42,'container-1')`,
		workloadID, uuid.NewString(), consumerID, make([]byte, 32), []byte("definition"), providerID,
	); err != nil {
		t.Fatalf("seed workload: %v", err)
	}
	evidenceID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO metering_evidence (evidence_id, provider_id, workload_id, lease_id, sequence, period_start, period_end,
		    metering_schema_version, cpu_core_seconds, ram_mb_seconds, storage_gb_seconds, network_egress_mb, network_ingress_mb,
		    gpu_seconds, evidence_hash, signature)
		VALUES ($1,$2,$3,42,1,now() - interval '1 minute',now(),1,10,20,30,5,5,0,$4,$5)`,
		evidenceID, providerID, workloadID, make([]byte, 32), make([]byte, 64),
	); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	invoiceLineID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO invoice_lines (invoice_line_id, evidence_id, provider_id, consumer_id, workload_id, lease_id, price_version,
		    cpu_amount, ram_amount, storage_amount, network_amount, total_amount, evidence_hash)
		VALUES ($1,$2,$3,$4,$5,42,1,1,1,1,1,4,$6)`,
		invoiceLineID, evidenceID, providerID, consumerID, workloadID, make([]byte, 32),
	); err != nil {
		t.Fatalf("seed invoice line: %v", err)
	}
	return invoiceLineID
}

func TestMyInvoiceLinesAreVisibleOnlyToTheirConsumer(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	aliceID, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, bobKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	line := insertInvoiceLineFor(t, ctx, pool, aliceID)

	if unauth := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines", ""); unauth.Code != http.StatusUnauthorized {
		t.Fatalf("no key: status = %d, want 401", unauth.Code)
	}

	list := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines", aliceKey)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), line) {
		t.Fatalf("alice's list: status %d body %s, want her line", list.Code, list.Body.String())
	}
	bobList := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines", bobKey)
	if bobList.Code != http.StatusOK || strings.Contains(bobList.Body.String(), line) {
		t.Fatalf("bob's list: status %d must not contain alice's line: %s", bobList.Code, bobList.Body.String())
	}

	existing := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines/"+line, bobKey)
	absent := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines/"+uuid.NewString(), bobKey)
	if existing.Code != http.StatusNotFound || absent.Code != http.StatusNotFound {
		t.Fatalf("bob's reads: existing %d, absent %d, want 404 for both", existing.Code, absent.Code)
	}
	if existing.Body.String() != absent.Body.String() {
		t.Fatalf("another consumer's line and a missing one must answer identically: %s vs %s", existing.Body.String(), absent.Body.String())
	}

	own := doAuthedGet(t, server.Handler(), "/api/v1/my/invoice-lines/"+line, aliceKey)
	if own.Code != http.StatusOK {
		t.Fatalf("alice's read: status = %d, body %s", own.Code, own.Body.String())
	}
	var view map[string]any
	if err := json.Unmarshal(own.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view["total_amount"] != float64(4) || view["sequence"] != float64(1) {
		t.Fatalf("alice's line = %v, want total 4 and sequence 1", view)
	}
}

func TestTenantsAndProvidersSeeTheBillingDate(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	repository := metering.NewPostgresRepository(pool)
	server.WithMetering(repository)
	_, key := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	if _, err := pool.Exec(ctx, `DELETE FROM metering_epoch`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM metering_epoch`) })

	shown := func(path, apiKey string) any {
		t.Helper()
		response := doAuthedGet(t, server.Handler(), path, apiKey)
		if response.Code != http.StatusOK {
			t.Fatalf("%s: status %d body %s", path, response.Code, response.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		date, ok := body["metering_epoch"]
		if !ok {
			t.Fatalf("%s: no metering_epoch in %s", path, response.Body.String())
		}
		return date
	}
	for _, want := range []any{nil, "2999-01-02T03:04:05Z"} {
		if want != nil {
			if _, err := repository.StoreEpoch(ctx, time.Date(2999, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
				t.Fatal(err)
			}
		}
		// Without a key: a provider has no account here.
		if got := shown("/api/v1/metering/epoch", ""); got != want {
			t.Fatalf("public date = %v, want %v", got, want)
		}
		if got := shown("/api/v1/my/invoice-lines", key); got != want {
			t.Fatalf("date with invoice lines = %v, want %v", got, want)
		}
	}
}

func TestWorkloadUsageIsShownToItsOwnerOnly(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	aliceID, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, bobKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	line := insertInvoiceLineFor(t, ctx, pool, aliceID)
	var workloadID string
	if err := pool.QueryRow(ctx, `SELECT workload_id FROM invoice_lines WHERE invoice_line_id=$1`, line).Scan(&workloadID); err != nil {
		t.Fatal(err)
	}
	// The workload was created a while before its statement.
	if _, err := pool.Exec(ctx, `UPDATE workloads SET created_at = now() - interval '2 minutes' WHERE workload_id=$1`, workloadID); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/my/workloads/" + workloadID + "/usage"

	if other := doAuthedGet(t, server.Handler(), path, bobKey); other.Code != http.StatusNotFound {
		t.Fatalf("another tenant: status %d body %s, want 404", other.Code, other.Body.String())
	}
	read := func(query string) (periods []metering.UsagePeriod, next string) {
		t.Helper()
		response := doAuthedGet(t, server.Handler(), path+query, aliceKey)
		if response.Code != http.StatusOK {
			t.Fatalf("status %d body %s", response.Code, response.Body.String())
		}
		var body struct {
			Periods []metering.UsagePeriod `json:"periods"`
			Next    string                 `json:"next_cursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Periods, body.Next
	}
	periods, next := read("")
	if next != "" || len(periods) != 1 || periods[0].Status != metering.StatusMeasured ||
		periods[0].InvoiceLineID != line || periods[0].RAMMBSeconds == nil || *periods[0].RAMMBSeconds != 20 {
		t.Fatalf("periods = %+v, next %q", periods, next)
	}
	if after, _ := read("?cursor=1"); len(after) != 0 {
		t.Fatalf("after the only statement: %+v", after)
	}
}

func TestConsumerRaisesAndReadsDisputesOnOwnLineOnly(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	server.WithMetering(metering.NewPostgresRepository(pool))
	aliceID, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, bobKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	line := insertInvoiceLineFor(t, ctx, pool, aliceID)
	path := "/api/v1/my/invoice-lines/" + line + "/disputes"

	if empty := doAuthedJSONPost(t, server.Handler(), path, aliceKey, map[string]string{"reason": "   "}); empty.Code != http.StatusBadRequest {
		t.Fatalf("blank reason: status = %d, want 400", empty.Code)
	}
	if stranger := doAuthedJSONPost(t, server.Handler(), path, bobKey, map[string]string{"reason": "not mine"}); stranger.Code != http.StatusNotFound {
		t.Fatalf("bob disputes alice's line: status = %d, want 404", stranger.Code)
	}

	raised := doAuthedJSONPost(t, server.Handler(), path, aliceKey, map[string]any{"reason": "usage looks too high", "raised_by": "provider"})
	if raised.Code != http.StatusCreated {
		t.Fatalf("alice disputes: status = %d, body %s", raised.Code, raised.Body.String())
	}
	var dispute metering.Dispute
	if err := json.Unmarshal(raised.Body.Bytes(), &dispute); err != nil {
		t.Fatal(err)
	}
	if dispute.RaisedBy != metering.DisputePartyPayer {
		t.Fatalf("raised_by = %q, want payer: the caller cannot choose the party", dispute.RaisedBy)
	}

	listed := doAuthedGet(t, server.Handler(), path, aliceKey)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), dispute.DisputeID) {
		t.Fatalf("alice lists disputes: status %d body %s", listed.Code, listed.Body.String())
	}
	if bobList := doAuthedGet(t, server.Handler(), path, bobKey); bobList.Code != http.StatusNotFound {
		t.Fatalf("bob lists alice's disputes: status = %d, want 404", bobList.Code)
	}
}
