package neutron_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/uuid"
)

// keyedPost posts body with an Idempotency-Key header and returns the status and the raw response.
func keyedPost(handler http.Handler, path, token, key string, body map[string]any) (int, string) {
	encoded, _ := json.Marshal(body)
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Auth-Token", token)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder.Code, recorder.Body.String()
}

func countRows(t *testing.T, server testServer, table, projectID string) int {
	t.Helper()
	var n int
	if err := server.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+table+" WHERE project_id = $1", projectID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A repeat of a keyed network create returns the first network; one row is made.
func TestCreateNetworkRepeatedWithTheSameKeyReturnsTheFirst(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	key := uuid.NewString()
	body := map[string]any{"network": map[string]any{"name": "keyed"}}
	status, first := keyedPost(server.handler, "/v2.0/networks", token, key, body)
	if status != http.StatusCreated {
		t.Fatalf("first status = %d, body=%s", status, first)
	}
	status, repeat := keyedPost(server.handler, "/v2.0/networks", token, key, body)
	if status != http.StatusCreated || repeat != first {
		t.Fatalf("repeat = %d %s, want the first answer %s", status, repeat, first)
	}
	if n := countRows(t, server, "neutron_networks", projectID); n != 1 {
		t.Fatalf("networks = %d, want 1", n)
	}
}

// The same key with another network is refused.
func TestCreateNetworkReusedKeyWithAnotherRequestIsRefused(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	key := uuid.NewString()
	if status, body := keyedPost(server.handler, "/v2.0/networks", token, key, map[string]any{"network": map[string]any{"name": "one"}}); status != http.StatusCreated {
		t.Fatalf("first status = %d, body=%s", status, body)
	}
	status, body := keyedPost(server.handler, "/v2.0/networks", token, key, map[string]any{"network": map[string]any{"name": "two"}})
	if status != http.StatusConflict {
		t.Fatalf("other request with a used key: status = %d, want 409; body=%s", status, body)
	}
	if n := countRows(t, server, "neutron_networks", projectID); n != 1 {
		t.Fatalf("networks = %d, want 1", n)
	}
}

// Concurrent network creates with one key make one network and one answer.
func TestCreateNetworkConcurrentSameKeyMakesOne(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	key := uuid.NewString()
	var wg sync.WaitGroup
	var mu sync.Mutex
	answers := map[string]int{}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, body := keyedPost(server.handler, "/v2.0/networks", token, key, map[string]any{"network": map[string]any{"name": "race"}})
			mu.Lock()
			defer mu.Unlock()
			answers[body]++
		}()
	}
	wg.Wait()
	if n := countRows(t, server, "neutron_networks", projectID); n != 1 {
		t.Fatalf("networks = %d, want 1", n)
	}
	if len(answers) != 1 {
		t.Fatalf("%d distinct answers for one key, want 1", len(answers))
	}
}

// A repeat of a keyed subnet, port, security group and rule create returns the first answer.
func TestKeyedCreatesRepeatWithTheSameKey(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	networkID, _ := createNetworkAndSubnet(t, server, token, "10.90.0.0/24")

	subnetKey := uuid.NewString()
	subnetBody := map[string]any{"subnet": map[string]any{"network_id": networkID, "cidr": "10.91.0.0/24"}}
	s1, subFirst := keyedPost(server.handler, "/v2.0/subnets", token, subnetKey, subnetBody)
	s2, subRepeat := keyedPost(server.handler, "/v2.0/subnets", token, subnetKey, subnetBody)
	if s1 != http.StatusCreated || s2 != http.StatusCreated || subRepeat != subFirst {
		t.Fatalf("subnet: %d %d; repeat %s, first %s", s1, s2, subRepeat, subFirst)
	}

	portKey := uuid.NewString()
	var subnetID string
	var subnet map[string]any
	if err := json.Unmarshal([]byte(subFirst), &subnet); err != nil {
		t.Fatal(err)
	}
	subnetID = subnet["subnet"].(map[string]any)["id"].(string)
	portBody := map[string]any{"port": map[string]any{"network_id": networkID, "subnet_id": subnetID}}
	p1, portFirst := keyedPost(server.handler, "/v2.0/ports", token, portKey, portBody)
	p2, portRepeat := keyedPost(server.handler, "/v2.0/ports", token, portKey, portBody)
	if p1 != http.StatusCreated || p2 != http.StatusCreated || portRepeat != portFirst {
		t.Fatalf("port: %d %d; repeat %s, first %s", p1, p2, portRepeat, portFirst)
	}

	groupKey := uuid.NewString()
	groupBody := map[string]any{"security_group": map[string]any{"name": "web"}}
	g1, groupFirst := keyedPost(server.handler, "/v2.0/security-groups", token, groupKey, groupBody)
	g2, groupRepeat := keyedPost(server.handler, "/v2.0/security-groups", token, groupKey, groupBody)
	if g1 != http.StatusCreated || g2 != http.StatusCreated || groupRepeat != groupFirst {
		t.Fatalf("security group: %d %d; repeat %s, first %s", g1, g2, groupRepeat, groupFirst)
	}
	var group map[string]any
	if err := json.Unmarshal([]byte(groupFirst), &group); err != nil {
		t.Fatal(err)
	}
	groupID := group["security_group"].(map[string]any)["id"].(string)

	ruleKey := uuid.NewString()
	ruleBody := map[string]any{"security_group_rule": map[string]any{
		"security_group_id": groupID, "direction": "ingress", "protocol": "tcp",
		"port_range_min": 22, "port_range_max": 22, "remote_ip_prefix": "10.0.0.0/8",
	}}
	r1, ruleFirst := keyedPost(server.handler, "/v2.0/security-group-rules", token, ruleKey, ruleBody)
	r2, ruleRepeat := keyedPost(server.handler, "/v2.0/security-group-rules", token, ruleKey, ruleBody)
	if r1 != http.StatusCreated || r2 != http.StatusCreated || ruleRepeat != ruleFirst {
		t.Fatalf("rule: %d %d; repeat %s, first %s", r1, r2, ruleRepeat, ruleFirst)
	}
}

// A repeat after the resource was deleted is refused with 409, not answered as an outage that a client retries.
func TestKeyedCreatesAfterADeleteAreRefused(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	networkID, _ := createNetworkAndSubnet(t, server, token, "10.92.0.0/24")
	create := func(path, key, kind string, fields map[string]any) (int, string) {
		status, body := keyedPost(server.handler, path, token, key, map[string]any{kind: fields})
		var decoded map[string]map[string]any
		_ = json.Unmarshal([]byte(body), &decoded)
		id, _ := decoded[kind]["id"].(string)
		return status, id
	}
	remove := func(path string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodDelete, path, nil)
		request.Header.Set("X-Auth-Token", token)
		recorder := httptest.NewRecorder()
		server.handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("delete %s: status = %d, body=%s", path, recorder.Code, recorder.Body.String())
		}
	}
	_, keptSubnet := create("/v2.0/subnets", uuid.NewString(), "subnet", map[string]any{"network_id": networkID, "cidr": "10.93.0.0/24"})
	_, keptGroup := create("/v2.0/security-groups", uuid.NewString(), "security_group", map[string]any{"name": "kept"})
	for _, c := range []struct {
		path, kind string
		fields     map[string]any
	}{
		{"/v2.0/networks", "network", map[string]any{"name": "gone"}},
		{"/v2.0/subnets", "subnet", map[string]any{"network_id": networkID, "cidr": "10.94.0.0/24"}},
		{"/v2.0/ports", "port", map[string]any{"network_id": networkID, "subnet_id": keptSubnet}},
		{"/v2.0/security-groups", "security_group", map[string]any{"name": "gone"}},
		{"/v2.0/security-group-rules", "security_group_rule", map[string]any{"security_group_id": keptGroup, "direction": "ingress", "protocol": "icmp", "remote_ip_prefix": "10.0.0.0/8"}},
	} {
		key := uuid.NewString()
		status, id := create(c.path, key, c.kind, c.fields)
		if status != http.StatusCreated || id == "" {
			t.Fatalf("%s: first status = %d, id %q", c.kind, status, id)
		}
		remove(c.path + "/" + id)
		if status, _ := create(c.path, key, c.kind, c.fields); status != http.StatusConflict {
			t.Errorf("%s: repeat after a delete: status = %d, want 409", c.kind, status)
		}
	}
}
