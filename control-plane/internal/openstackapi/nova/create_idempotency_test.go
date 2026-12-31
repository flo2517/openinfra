package nova_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/openstackapi/glance"
	"github.com/openinfra/network/internal/projects"
)

// doKeyedServerCreate posts a server create with an Idempotency-Key header, as a client repeats a create after a
// lost answer.
func doKeyedServerCreate(s testServer, projectID, token, key, name, imageID string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "/v2.1/"+projectID+"/servers", bytes.NewReader(createServerBody(name, imageID, "1", nil)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Auth-Token", token)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	s.handler.ServeHTTP(recorder, request)
	return recorder
}

func countProjectWorkloads(t *testing.T, s testServer, projectID string) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM workloads WHERE project_id = $1`, projectID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A repeat with the same key returns the first server and takes no new quota: the quota holds one flavor-1 server,
// so an unkeyed second create is refused, while the keyed repeat still returns the first answer.
func TestCreateServerRepeatedWithTheSameKeyReturnsTheFirstServer(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "keyed", projects.RoleMember)
	imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
	if err := s.projects.SetQuota(ctx, projects.Quota{
		ProjectID: actor.projectID, MaxCPUMillicores: 1000, MaxRAMMB: 100_000, MaxStorageGB: 100_000, MaxWorkloads: 100,
	}); err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()

	first := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first status = %d, body=%s", first.Code, first.Body.String())
	}
	repeat := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID)
	if repeat.Code != http.StatusAccepted {
		t.Fatalf("repeat status = %d, want the first answer 202; body=%s", repeat.Code, repeat.Body.String())
	}
	if first.Body.String() != repeat.Body.String() {
		t.Fatalf("repeat body differs:\nfirst=%s\nrepeat=%s", first.Body.String(), repeat.Body.String())
	}
	if n := countProjectWorkloads(t, s, actor.projectID); n != 1 {
		t.Fatalf("workloads = %d, want 1 after a repeated keyed create", n)
	}
}

// The same key with another order is refused as a conflict and creates nothing.
func TestCreateServerReusedKeyWithAnotherOrderIsRefused(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "keyed-conflict", projects.RoleMember)
	imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
	key := uuid.NewString()
	if r := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID); r.Code != http.StatusAccepted {
		t.Fatalf("first status = %d, body=%s", r.Code, r.Body.String())
	}
	other := doKeyedServerCreate(s, actor.projectID, actor.token, key, "another-name-is-another-order-too-no", imageID)
	if other.Code != http.StatusConflict {
		t.Fatalf("other order with a used key: status = %d, want 409; body=%s", other.Code, other.Body.String())
	}
	if n := countProjectWorkloads(t, s, actor.projectID); n != 1 {
		t.Fatalf("workloads = %d, want 1: the refused request must create nothing", n)
	}
}

// Two creates with the same key at the same moment make one server, and both get the same answer.
func TestCreateServerConcurrentSameKeyMakesOneServer(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "keyed-race", projects.RoleMember)
	imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
	key := uuid.NewString()

	const concurrency = 6
	var wg sync.WaitGroup
	var mu sync.Mutex
	answers := map[string]int{}
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID)
			mu.Lock()
			defer mu.Unlock()
			if r.Code != http.StatusAccepted {
				t.Errorf("concurrent keyed create status = %d, body=%s", r.Code, r.Body.String())
			}
			answers[r.Body.String()]++
		}()
	}
	wg.Wait()
	if n := countProjectWorkloads(t, s, actor.projectID); n != 1 {
		t.Fatalf("workloads = %d, want 1 from %d concurrent creates with one key", n, concurrency)
	}
	if len(answers) != 1 {
		t.Fatalf("%d distinct answers for one key, want 1", len(answers))
	}
}

// A create with no key keeps today's behaviour: each call makes its own server.
func TestCreateServerWithoutAKeyMakesEachTime(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "unkeyed", projects.RoleMember)
	imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
	for i := 0; i < 2; i++ {
		if r := doKeyedServerCreate(s, actor.projectID, actor.token, "", fmt.Sprintf("srv-%d", i), imageID); r.Code != http.StatusAccepted {
			t.Fatalf("unkeyed create %d status = %d, body=%s", i, r.Code, r.Body.String())
		}
	}
	if n := countProjectWorkloads(t, s, actor.projectID); n != 2 {
		t.Fatalf("workloads = %d, want 2 for two unkeyed creates", n)
	}
}

// A create that was cut short after its workload was recorded, and before its server record, is finished by a
// repeat with the same key.
func TestCreateServerRepeatFinishesACreateThatWasCutShort(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "keyed-cut", projects.RoleMember)
	imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
	key := uuid.NewString()
	first := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first status = %d, body=%s", first.Code, first.Body.String())
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM nova_server_metadata WHERE workload_id IN (SELECT workload_id FROM workloads WHERE project_id = $1)`, actor.projectID); err != nil {
		t.Fatal(err)
	}
	repeat := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID)
	if repeat.Code != http.StatusAccepted || repeat.Body.String() != first.Body.String() {
		t.Fatalf("repeat status = %d, body=%s, want the first answer %s", repeat.Code, repeat.Body.String(), first.Body.String())
	}
	if n := countProjectWorkloads(t, s, actor.projectID); n != 1 {
		t.Fatalf("workloads = %d, want 1", n)
	}
	if other := doKeyedServerCreate(s, actor.projectID, actor.token, key, "other", imageID); other.Code != http.StatusConflict {
		t.Fatalf("another create with the key: status = %d, want 409", other.Code)
	}
}

// One key in two projects names two servers.
func TestCreateServerSameKeyInAnotherProjectIsAnotherServer(t *testing.T) {
	ctx, s := newTestServer(t)
	key := uuid.NewString()
	for _, name := range []string{"keyed-one", "keyed-two"} {
		actor := newProjectActor(t, ctx, s, name, projects.RoleMember)
		imageID := registerGlanceImage(t, ctx, s, actor.projectID, testImageSourceRef, testImageDigest, glance.VisibilityPrivate)
		if r := doKeyedServerCreate(s, actor.projectID, actor.token, key, "srv", imageID); r.Code != http.StatusAccepted {
			t.Fatalf("%s: status = %d, body=%s", name, r.Code, r.Body.String())
		}
		if n := countProjectWorkloads(t, s, actor.projectID); n != 1 {
			t.Fatalf("%s: workloads = %d, want 1", name, n)
		}
	}
}
