package glance_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// doKeyedImageCreate posts an image create with an Idempotency-Key header.
func doKeyedImageCreate(t *testing.T, server testServer, token, key, name string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/v2/images", bytes.NewReader(createImageBody(name, "https://example.invalid/x.qcow2", validDigest, "")))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Auth-Token", token)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	server.handler.ServeHTTP(recorder, request)
	return recorder
}

// A repeat with the same key returns the first image; no second image is made.
func TestCreateImageRepeatedWithTheSameKeyReturnsTheFirstImage(t *testing.T) {
	ctx, server := newTestServer(t)
	token, _ := scopedToken(t, ctx, server, "alpha")
	key := uuid.NewString()
	first := doKeyedImageCreate(t, server, token, key, "base")
	if first.Code != http.StatusCreated {
		t.Fatalf("first status = %d, body=%s", first.Code, first.Body.String())
	}
	repeat := doKeyedImageCreate(t, server, token, key, "base")
	if repeat.Code != http.StatusCreated || repeat.Body.String() != first.Body.String() {
		t.Fatalf("repeat = %d %s, want the first answer %s", repeat.Code, repeat.Body.String(), first.Body.String())
	}
}

// The same key with another request is refused.
func TestCreateImageReusedKeyWithAnotherRequestIsRefused(t *testing.T) {
	ctx, server := newTestServer(t)
	token, _ := scopedToken(t, ctx, server, "alpha")
	key := uuid.NewString()
	if r := doKeyedImageCreate(t, server, token, key, "base"); r.Code != http.StatusCreated {
		t.Fatalf("first status = %d, body=%s", r.Code, r.Body.String())
	}
	other := doKeyedImageCreate(t, server, token, key, "another")
	if other.Code != http.StatusConflict {
		t.Fatalf("other request with a used key: status = %d, want 409; body=%s", other.Code, other.Body.String())
	}
}

// Two creates with one key at the same moment make one image and one answer.
func TestCreateImageConcurrentSameKeyMakesOneImage(t *testing.T) {
	ctx, server := newTestServer(t)
	token, _ := scopedToken(t, ctx, server, "alpha")
	key := uuid.NewString()
	var wg sync.WaitGroup
	var mu sync.Mutex
	answers := map[string]int{}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := doKeyedImageCreate(t, server, token, key, "base")
			mu.Lock()
			defer mu.Unlock()
			if r.Code != http.StatusCreated {
				t.Errorf("concurrent keyed create status = %d, body=%s", r.Code, r.Body.String())
			}
			answers[r.Body.String()]++
		}()
	}
	wg.Wait()
	if len(answers) != 1 {
		t.Fatalf("%d distinct answers for one key, want 1", len(answers))
	}
}

// A key that is not a UUID is refused.
func TestCreateImageRejectsAKeyThatIsNotAUUID(t *testing.T) {
	ctx, server := newTestServer(t)
	token, _ := scopedToken(t, ctx, server, "alpha")
	if r := doKeyedImageCreate(t, server, token, "not-a-uuid", "base"); r.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", r.Code, r.Body.String())
	}
}

// A repeat after the image was deleted is refused with 409.
func TestCreateImageRepeatAfterADeleteIsRefused(t *testing.T) {
	ctx, server := newTestServer(t)
	token, _ := scopedToken(t, ctx, server, "alpha")
	key := uuid.NewString()
	first := doKeyedImageCreate(t, server, token, key, "base")
	var image struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &image); err != nil || first.Code != http.StatusCreated || image.ID == "" {
		t.Fatalf("first status = %d, body=%s", first.Code, first.Body.String())
	}
	request := httptest.NewRequest(http.MethodDelete, "/v2/images/"+image.ID, nil)
	request.Header.Set("X-Auth-Token", token)
	removed := httptest.NewRecorder()
	server.handler.ServeHTTP(removed, request)
	if removed.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body=%s", removed.Code, removed.Body.String())
	}
	if r := doKeyedImageCreate(t, server, token, key, "base"); r.Code != http.StatusConflict {
		t.Fatalf("repeat after a delete: status = %d, want 409; body=%s", r.Code, r.Body.String())
	}
}
