package dashboard

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/userauth"
)

// submitWithRequestID posts the valid submit body with the given request_id
// and returns the recorder plus the parsed workload_id (empty on refusal).
func submitWithRequestID(t *testing.T, server http.Handler, key, requestID string, mutate func(*submitWorkloadRequestBody)) (*submitAnswer, string) {
	t.Helper()
	body := validSubmitWorkloadBody()
	body.RequestID = requestID
	if mutate != nil {
		mutate(&body)
	}
	recorder := doAuthedJSONPost(t, server, "/api/v1/my/workloads", key, body)
	var response struct {
		WorkloadID string `json:"workload_id"`
	}
	_ = json.Unmarshal(recorder.Body.Bytes(), &response)
	return &submitAnswer{recorder.Code, recorder.Body.String()}, response.WorkloadID
}

// submitAnswer keeps the status and body the handler really sent, so a
// failure message shows them.
type submitAnswer struct {
	code int
	body string
}

// TestSubmitWithTheSameRequestIDReturnsTheWorkloadTheFirstCallCreated is the
// timeout case: the form keeps its request_id and sends the same order again,
// and the second answer must be the first workload, not a second one.
func TestSubmitWithTheSameRequestIDReturnsTheWorkloadTheFirstCallCreated(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	_, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	requestID := uuid.NewString()

	first, firstID := submitWithRequestID(t, server.Handler(), aliceKey, requestID, nil)
	if first.code != http.StatusAccepted {
		t.Fatalf("first status = %d, want 202: %s", first.code, first.body)
	}
	second, secondID := submitWithRequestID(t, server.Handler(), aliceKey, requestID, nil)
	if second.code != http.StatusAccepted {
		t.Fatalf("replay status = %d, want 202: %s", second.code, second.body)
	}
	if secondID != firstID {
		t.Fatalf("replay workload_id = %q, want the first call's %q", secondID, firstID)
	}

	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM workloads`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("workload rows = %d, want 1: a replay must not create a second workload", rows)
	}
}

// TestSubmitWithTheSameRequestIDAndAnotherOrderIsRefused proves the old
// workload is not handed back for a changed order.
func TestSubmitWithTheSameRequestIDAndAnotherOrderIsRefused(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	_, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	requestID := uuid.NewString()

	_, firstID := submitWithRequestID(t, server.Handler(), aliceKey, requestID, nil)
	if firstID == "" {
		t.Fatal("the first submission must succeed before the order can change")
	}
	changed, changedID := submitWithRequestID(t, server.Handler(), aliceKey, requestID, func(b *submitWorkloadRequestBody) {
		b.CPUCores = 2
	})
	if changed.code != http.StatusConflict {
		t.Fatalf("changed-order status = %d, want 409: %s", changed.code, changed.body)
	}
	if changedID != "" || strings.Contains(changed.body, firstID) {
		t.Fatalf("a refused order must not reveal or return the old workload: %s", changed.body)
	}
	if !strings.Contains(changed.body, "request_id") {
		t.Fatalf("the refusal must name the request_id so the client knows to send a new one: %s", changed.body)
	}

	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM workloads`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("workload rows = %d, want 1", rows)
	}
}

// TestSubmitWithAnotherOwnersRequestIDFindsNothingOfTheirs proves a request_id
// is only ever a replay for its own owner.
func TestSubmitWithAnotherOwnersRequestIDFindsNothingOfTheirs(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	_, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	_, bobKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)
	requestID := uuid.NewString()

	_, aliceID := submitWithRequestID(t, server.Handler(), aliceKey, requestID, nil)
	if aliceID == "" {
		t.Fatal("alice's submission must succeed first")
	}
	bob, bobID := submitWithRequestID(t, server.Handler(), bobKey, requestID, nil)
	if bob.code == http.StatusAccepted {
		t.Fatalf("bob reused alice's request_id and was accepted: %s", bob.body)
	}
	if bobID != "" || strings.Contains(bob.body, aliceID) {
		t.Fatalf("bob's refusal must not reveal alice's workload: %s", bob.body)
	}
}

// TestSubmitWithoutRequestIDKeepsCreatingANewWorkloadEachTime is the
// compatibility case: a client that sends no id behaves exactly as before.
func TestSubmitWithoutRequestIDKeepsCreatingANewWorkloadEachTime(t *testing.T) {
	ctx, server, pool := newAuthTestServer(t)
	_, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)

	first, firstID := submitWithRequestID(t, server.Handler(), aliceKey, "", nil)
	second, secondID := submitWithRequestID(t, server.Handler(), aliceKey, "", nil)
	if first.code != http.StatusAccepted || second.code != http.StatusAccepted {
		t.Fatalf("statuses = %d, %d, want 202, 202", first.code, second.code)
	}
	if firstID == secondID {
		t.Fatalf("two submissions without a request_id returned the same workload %q", firstID)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM workloads`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("workload rows = %d, want 2", rows)
	}
}

// TestSubmitRejectsARequestIDThatIsNotAUUID stops a malformed id before it
// reaches the replay lookup.
func TestSubmitRejectsARequestIDThatIsNotAUUID(t *testing.T) {
	_, server, _ := newAuthTestServer(t)
	_, aliceKey := issueSessionKeyForUser(t, server, userauth.RoleTenant)

	bad, _ := submitWithRequestID(t, server.Handler(), aliceKey, "not-a-uuid", nil)
	if bad.code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", bad.code, bad.body)
	}
}
