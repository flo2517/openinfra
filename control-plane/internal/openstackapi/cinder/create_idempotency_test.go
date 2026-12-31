package cinder_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/openstackapi/cinder"
	"github.com/openinfra/network/internal/projects"
)

// doKeyedCreate posts a volume create with an Idempotency-Key header, the way a client repeats a create after a
// lost answer.
func doKeyedCreate(t *testing.T, s testServer, projectID, token, key string, name string, sizeGB int64) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/v3/"+projectID+"/volumes", bytes.NewReader(createVolumeBody(name, sizeGB)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Auth-Token", token)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	s.handler.ServeHTTP(recorder, request)
	return recorder
}

// A repeat with the same key and the same request returns the first volume and charges nothing again.
func TestCreateVolumeRepeatedWithTheSameKeyReturnsTheFirstVolume(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	if err := s.projects.SetQuota(ctx, projects.Quota{ProjectID: actor.projectID, MaxCPUMillicores: 1000, MaxRAMMB: 1000, MaxStorageGB: 5, MaxWorkloads: 10}); err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()

	first := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 5)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first create status = %d, body=%s", first.Code, first.Body.String())
	}
	// The quota is full after the first create, so a second, unkeyed create would be refused. The keyed repeat must
	// still return the first answer, not a quota refusal.
	repeat := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 5)
	if repeat.Code != http.StatusAccepted {
		t.Fatalf("repeat status = %d, want the first answer 202; body=%s", repeat.Code, repeat.Body.String())
	}
	if first.Body.String() != repeat.Body.String() {
		t.Fatalf("repeat body differs from the first answer:\nfirst=%s\nrepeat=%s", first.Body.String(), repeat.Body.String())
	}
	volumes, err := cinder.NewPostgresRepository(s.pool).ListVolumes(ctx, actor.projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 1 {
		t.Fatalf("volumes = %d, want 1 after a repeated keyed create", len(volumes))
	}
}

// The same key with another request is refused, and creates nothing.
func TestCreateVolumeReusedKeyWithAnotherRequestIsRefused(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	key := uuid.NewString()
	if r := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 1); r.Code != http.StatusAccepted {
		t.Fatalf("first create status = %d, body=%s", r.Code, r.Body.String())
	}
	other := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 2)
	if other.Code != http.StatusConflict {
		t.Fatalf("different request with a used key: status = %d, want 409; body=%s", other.Code, other.Body.String())
	}
	volumes, err := cinder.NewPostgresRepository(s.pool).ListVolumes(ctx, actor.projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 1 {
		t.Fatalf("volumes = %d, want 1: the refused request must create nothing", len(volumes))
	}
}

// Two requests with the same key at the same moment create one volume, and both get the same answer.
func TestCreateVolumeConcurrentSameKeyCreatesOneVolume(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	key := uuid.NewString()

	const concurrency = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	bodies := map[string]int{}
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 1)
			mu.Lock()
			defer mu.Unlock()
			if r.Code != http.StatusAccepted {
				t.Errorf("concurrent keyed create status = %d, body=%s", r.Code, r.Body.String())
			}
			bodies[r.Body.String()]++
		}()
	}
	wg.Wait()
	volumes, err := cinder.NewPostgresRepository(s.pool).ListVolumes(ctx, actor.projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 1 {
		t.Fatalf("volumes = %d, want 1 from %d concurrent creates with one key", len(volumes), concurrency)
	}
	if len(bodies) != 1 {
		t.Fatalf("%d distinct answers for one key, want 1: %v", len(bodies), bodies)
	}
}

// A create with no key keeps today's behaviour: each call creates its own volume.
func TestCreateVolumeWithoutAKeyCreatesEachTime(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	for i := 0; i < 2; i++ {
		if r := doKeyedCreate(t, s, actor.projectID, actor.token, "", fmt.Sprintf("vol-%d", i), 1); r.Code != http.StatusAccepted {
			t.Fatalf("unkeyed create %d status = %d, body=%s", i, r.Code, r.Body.String())
		}
	}
	volumes, err := cinder.NewPostgresRepository(s.pool).ListVolumes(ctx, actor.projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 2 {
		t.Fatalf("volumes = %d, want 2 for two unkeyed creates", len(volumes))
	}
}

// A key that is not a UUID is refused before anything is created.
func TestCreateVolumeRejectsAKeyThatIsNotAUUID(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	r := doKeyedCreate(t, s, actor.projectID, actor.token, "not-a-uuid", "vol", 1)
	if r.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", r.Code, r.Body.String())
	}
	volumes, err := cinder.NewPostgresRepository(s.pool).ListVolumes(ctx, actor.projectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 0 {
		t.Fatalf("volumes = %d, want 0", len(volumes))
	}
}

// A repeat after the volume was deleted is refused: a deleted volume is not an answer to a create.
func TestCreateVolumeRepeatAfterTheVolumeWasDeletedIsRefused(t *testing.T) {
	ctx, s := newTestServer(t)
	actor := newProjectActor(t, ctx, s, "alpha")
	key := uuid.NewString()
	if r := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 1); r.Code != http.StatusAccepted {
		t.Fatalf("first create status = %d, body=%s", r.Code, r.Body.String())
	}
	if _, err := s.pool.Exec(ctx, `UPDATE cinder_volumes SET state = 'deleting', deleted_at = now() WHERE project_id = $1`, actor.projectID); err != nil {
		t.Fatal(err)
	}
	if r := doKeyedCreate(t, s, actor.projectID, actor.token, key, "vol", 1); r.Code != http.StatusConflict {
		t.Fatalf("repeat after a delete: status = %d, want 409; body=%s", r.Code, r.Body.String())
	}
}
