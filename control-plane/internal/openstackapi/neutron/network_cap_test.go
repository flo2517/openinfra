package neutron_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// setObjectCap sets the project's cap on networking objects. A quota row is what makes the project bounded.
func setObjectCap(t *testing.T, server testServer, projectID string, cap int) {
	t.Helper()
	_, err := server.pool.Exec(t.Context(), `INSERT INTO project_quotas (project_id, max_cpu_millicores, max_ram_mb, max_storage_gb, max_workloads, max_network_objects)
		VALUES ($1, 1000, 1024, 100, 10, $2)`, projectID, cap)
	if err != nil {
		t.Fatal(err)
	}
}

// The cap counts networks, subnets, ports, security groups and rules together: the next create past it is refused
// with 403, and the refused create leaves nothing behind.
func TestTheProjectCapRefusesTheNextNetworkingObject(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	setObjectCap(t, server, projectID, 3)
	createNetworkAndSubnet(t, server, token, "10.60.0.0/29") // two objects

	if status, body := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": "third"}}); status != http.StatusCreated {
		t.Fatalf("the third object is within the cap: got %d: %v", status, body)
	}
	before := countRows(t, server, "neutron_security_groups", projectID)
	status, body := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": "fourth"}})
	if status != http.StatusForbidden {
		t.Fatalf("the fourth object must be refused at the cap: got %d: %v", status, body)
	}
	if after := countRows(t, server, "neutron_security_groups", projectID); after != before {
		t.Fatalf("a refused create left a row: %d before, %d after", before, after)
	}
}

// Creates that race for the last slot admit exactly the cap, and no more.
func TestConcurrentCreatesAdmitExactlyTheCap(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	const cap = 5
	setObjectCap(t, server, projectID, cap)

	var created, refused atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			status, _ := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": uuid.NewString()}})
			switch status {
			case http.StatusCreated:
				created.Add(1)
			case http.StatusForbidden:
				refused.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if created.Load() != cap || refused.Load() != 20-cap {
		t.Fatalf("created %d and refused %d, want %d and %d", created.Load(), refused.Load(), cap, 20-cap)
	}
	if n := countRows(t, server, "neutron_security_groups", projectID); n != cap {
		t.Fatalf("rows stored = %d, want %d", n, cap)
	}
}

// A keyed create refused at the cap stores no idempotency key, so a later create with that key is not answered
// with the refused one.
func TestAKeyedCreateRefusedAtTheCapStoresNoKey(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	setObjectCap(t, server, projectID, 1)
	first := map[string]any{"security_group": map[string]any{"name": "only"}}
	if status, raw := keyedPost(server.handler, "/v2.0/security-groups", token, uuid.NewString(), first); status != http.StatusCreated {
		t.Fatalf("the one object within the cap: got %d: %s", status, raw)
	}
	keysBefore := countRows(t, server, "openstack_create_keys", projectID)
	key := uuid.NewString()
	if status, raw := keyedPost(server.handler, "/v2.0/security-groups", token, key, map[string]any{"security_group": map[string]any{"name": "over"}}); status != http.StatusForbidden {
		t.Fatalf("keyed create at the cap: got %d, want 403: %s", status, raw)
	}
	if after := countRows(t, server, "openstack_create_keys", projectID); after != keysBefore {
		t.Fatalf("a refused keyed create stored a key: %d before, %d after", keysBefore, after)
	}
}

// A project with no quota row gets the default cap: its 501st object is refused.
func TestAProjectWithNoQuotaRowGetsTheDefaultCap(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	if _, err := server.pool.Exec(ctx, `INSERT INTO neutron_security_groups (security_group_id, project_id, name, description)
		SELECT gen_random_uuid(), $1, 'bulk-' || g, '' FROM generate_series(1, $2) AS g`, projectID, 500); err != nil {
		t.Fatal(err)
	}
	status, body := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": "over"}})
	if status != http.StatusForbidden {
		t.Fatalf("with no quota row, the default cap must refuse: got %d: %v", status, body)
	}
}

// With no quota row there is still one lock: creates that race for the last slot of the default cap admit one.
func TestConcurrentCreatesWithNoQuotaRowAdmitOnlyTheLast(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	if _, err := server.pool.Exec(ctx, `INSERT INTO neutron_security_groups (security_group_id, project_id, name, description)
		SELECT gen_random_uuid(), $1, 'bulk-' || g, '' FROM generate_series(1, $2) AS g`, projectID, 499); err != nil {
		t.Fatal(err)
	}
	var created atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if status, _ := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": uuid.NewString()}}); status == http.StatusCreated {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	if created.Load() != 1 || countRows(t, server, "neutron_security_groups", projectID) != 500 {
		t.Fatalf("%d creates passed for one free slot", created.Load())
	}
}

// Deleting a group gives back its rules' places as well as its own.
func TestADeletedGroupGivesBackThePlacesOfItsRules(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	setObjectCap(t, server, projectID, 2)
	for round := range 3 {
		status, body := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": "g"}})
		if status != http.StatusCreated {
			t.Fatalf("round %d: group: got %d: %v", round, status, body)
		}
		id := body["security_group"].(map[string]any)["id"].(string)
		if status, body := doJSON(t, server.handler, "POST", "/v2.0/security-group-rules", token, map[string]any{"security_group_rule": map[string]any{
			"security_group_id": id, "direction": "ingress", "protocol": "tcp", "port_range_min": 443, "port_range_max": 443, "remote_ip_prefix": "0.0.0.0/0",
		}}); status != http.StatusCreated {
			t.Fatalf("round %d: rule: got %d: %v", round, status, body)
		}
		if status, body := doJSON(t, server.handler, "DELETE", "/v2.0/security-groups/"+id, token, nil); status != http.StatusNoContent {
			t.Fatalf("round %d: delete: got %d: %v", round, status, body)
		}
	}
}
