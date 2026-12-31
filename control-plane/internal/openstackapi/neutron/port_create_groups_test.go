package neutron_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// createGroup makes a security group in the project and returns its id.
func createGroup(t *testing.T, server testServer, token, name string) string {
	t.Helper()
	status, body := doJSON(t, server.handler, "POST", "/v2.0/security-groups", token, map[string]any{"security_group": map[string]any{"name": name}})
	if status != http.StatusCreated {
		t.Fatalf("create group %q: got %d: %v", name, status, body)
	}
	return body["security_group"].(map[string]any)["id"].(string)
}

// portGroupIDs returns the security group ids of a port, read back through the API.
func portGroupIDs(t *testing.T, server testServer, token, portID string) []string {
	t.Helper()
	status, body := doJSON(t, server.handler, "GET", "/v2.0/ports/"+portID, token, nil)
	if status != http.StatusOK {
		t.Fatalf("get port: got %d: %v", status, body)
	}
	var ids []string
	for _, g := range body["port"].(map[string]any)["security_groups"].([]any) {
		ids = append(ids, g.(string))
	}
	return ids
}

// A port created with security_groups has them attached at create, so a workload bound to it gets the rules.
func TestCreatePortAttachesTheGroupsItNames(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	networkID, subnetID := createNetworkAndSubnet(t, server, token, "10.46.0.0/29")
	groupID := createGroup(t, server, token, "web")

	status, body := doJSON(t, server.handler, "POST", "/v2.0/ports", token, map[string]any{
		"port": map[string]any{"network_id": networkID, "subnet_id": subnetID, "security_groups": []string{groupID}},
	})
	if status != http.StatusCreated {
		t.Fatalf("create with a group: got %d: %v", status, body)
	}
	portID := body["port"].(map[string]any)["id"].(string)
	if got := portGroupIDs(t, server, token, portID); len(got) != 1 || got[0] != groupID {
		t.Fatalf("the created port must carry the named group: %v", got)
	}
}

// A group of another project is refused at create, and no port is left behind.
func TestCreatePortRefusesAnotherProjectsGroupAndLeavesNoPort(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	ownerProject := createTestProject(t, ctx, server.pool)
	ownerToken := mintProjectScopedToken(t, ctx, server.pool, server.users, ownerProject)
	otherProject := createTestProject(t, ctx, server.pool)
	otherToken := mintProjectScopedToken(t, ctx, server.pool, server.users, otherProject)
	networkID, subnetID := createNetworkAndSubnet(t, server, ownerToken, "10.47.0.0/29")
	groupID := createGroup(t, server, otherToken, "theirs")

	status, body := doJSON(t, server.handler, "POST", "/v2.0/ports", ownerToken, map[string]any{
		"port": map[string]any{"network_id": networkID, "subnet_id": subnetID, "security_groups": []string{groupID}},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("another project's group must be refused at create: got %d: %v", status, body)
	}
	status, body = doJSON(t, server.handler, "GET", "/v2.0/ports?network_id="+networkID, ownerToken, nil)
	if ports, ok := body["ports"].([]any); status != http.StatusOK || !ok || len(ports) != 0 {
		t.Fatalf("the refused port must not be left behind: got %d: %v", status, body)
	}
}

// A repeat with the same key returns the first port and changes nothing: it neither attaches the groups of the
// repeat nor detaches the first ones. A repeat with other groups, or without the field, is a different request.
func TestKeyedPortCreateRepeatChangesNoGroups(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	networkID, subnetID := createNetworkAndSubnet(t, server, token, "10.48.0.0/29")
	first := createGroup(t, server, token, "first")
	second := createGroup(t, server, token, "second")
	key := uuid.NewString()
	path := "/v2.0/ports"
	request := map[string]any{"port": map[string]any{"network_id": networkID, "subnet_id": subnetID, "security_groups": []string{first}}}

	status, raw := keyedPost(server.handler, path, token, key, request)
	if status != http.StatusCreated {
		t.Fatalf("first keyed create: got %d: %s", status, raw)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatal(err)
	}
	portID := created["port"].(map[string]any)["id"].(string)

	status, raw = keyedPost(server.handler, path, token, key, request)
	if status != http.StatusCreated {
		t.Fatalf("repeat with the same request: got %d: %s", status, raw)
	}
	var repeated map[string]any
	if err := json.Unmarshal([]byte(raw), &repeated); err != nil {
		t.Fatal(err)
	}
	if got := repeated["port"].(map[string]any)["id"].(string); got != portID {
		t.Fatalf("repeat returned port %s, want the first %s", got, portID)
	}
	if got := portGroupIDs(t, server, token, portID); len(got) != 1 || got[0] != first {
		t.Fatalf("a repeat changed the groups: %v", got)
	}

	other := map[string]any{"port": map[string]any{"network_id": networkID, "subnet_id": subnetID, "security_groups": []string{second}}}
	if status, raw = keyedPost(server.handler, path, token, key, other); status != http.StatusConflict {
		t.Fatalf("repeat with other groups: got %d, want 409: %s", status, raw)
	}
	absent := map[string]any{"port": map[string]any{"network_id": networkID, "subnet_id": subnetID}}
	if status, raw = keyedPost(server.handler, path, token, key, absent); status != http.StatusConflict {
		t.Fatalf("repeat without the groups field: got %d, want 409: %s", status, raw)
	}
	if got := portGroupIDs(t, server, token, portID); len(got) != 1 || got[0] != first {
		t.Fatalf("a refused repeat changed the groups: %v", got)
	}
}
