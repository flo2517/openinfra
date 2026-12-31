package neutron_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/openinfra/network/internal/openstackapi/neutron"
)

// boundPort is a port with one group that has one rule, bound to a workload that is not deployed yet.
type boundPort struct {
	ctx                                          context.Context
	server                                       testServer
	projectID, token                             string
	networkID, subnetID                          string
	portID, groupID, ruleID, workloadID, spareID string
}

func newBoundPort(t *testing.T, cidr, providerID string) boundPort {
	t.Helper()
	ctx, server := newTestServer(t, &fakeZoneLister{})
	b := boundPort{ctx: ctx, server: server, projectID: createTestProject(t, ctx, server.pool)}
	b.token = mintProjectScopedToken(t, ctx, server.pool, server.users, b.projectID)
	b.networkID, b.subnetID = createNetworkAndSubnet(t, server, b.token, cidr)
	b.groupID, b.spareID = createGroup(t, server, b.token, "used"), createGroup(t, server, b.token, "spare")
	status, body := b.addRule(t, b.groupID, map[string]any{"port_range_min": 443, "port_range_max": 443})
	if status != http.StatusCreated {
		t.Fatalf("rule: %d %v", status, body)
	}
	b.ruleID = body["security_group_rule"].(map[string]any)["id"].(string)
	b.portID = b.newPort(t, b.groupID)
	b.workloadID = insertOpenWorkload(t, ctx, server.pool, providerID, b.projectID, "LEASED", 0, 0)
	if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": b.workloadID}); status != http.StatusOK {
		t.Fatalf("bind before the deploy: %d %v", status, body)
	}
	return b
}

func (b boundPort) newPort(t *testing.T, groups ...string) string {
	t.Helper()
	status, body := doJSON(t, b.server.handler, "POST", "/v2.0/ports", b.token, map[string]any{
		"port": map[string]any{"network_id": b.networkID, "subnet_id": b.subnetID, "security_groups": groups},
	})
	if status != http.StatusCreated {
		t.Fatalf("port: %d %v", status, body)
	}
	return body["port"].(map[string]any)["id"].(string)
}

func (b boundPort) updatePort(t *testing.T, portID string, fields map[string]any) (int, map[string]any) {
	t.Helper()
	return doJSON(t, b.server.handler, "PUT", "/v2.0/ports/"+portID, b.token, map[string]any{"port": fields})
}

func (b boundPort) addRule(t *testing.T, groupID string, extra map[string]any) (int, map[string]any) {
	t.Helper()
	rule := map[string]any{"security_group_id": groupID, "direction": "ingress", "protocol": "tcp", "port_range_min": 80, "port_range_max": 80, "remote_ip_prefix": "203.0.113.0/24"}
	for key, value := range extra {
		rule[key] = value
	}
	return doJSON(t, b.server.handler, "POST", "/v2.0/security-group-rules", b.token, map[string]any{"security_group_rule": rule})
}

func (b boundPort) setState(t *testing.T, state string) {
	t.Helper()
	if _, err := b.server.pool.Exec(b.ctx, `UPDATE workloads SET state = $2 WHERE workload_id = $1`, b.workloadID, state); err != nil {
		t.Fatal(err)
	}
}

func TestTheRulesOfADeployedWorkloadCannotChange(t *testing.T) {
	b := newBoundPort(t, "10.95.0.0/29", "provider-in-force-1")
	for _, state := range []string{"DEPLOYING", "RUNNING", "STOPPING", "FAILED"} { // FAILED with its lease still open
		b.setState(t, state)
		for name, call := range map[string]func() (int, map[string]any){
			"delete a rule": func() (int, map[string]any) {
				return doJSON(t, b.server.handler, "DELETE", "/v2.0/security-group-rules/"+b.ruleID, b.token, nil)
			},
			"add a rule": func() (int, map[string]any) { return b.addRule(t, b.groupID, nil) },
			"replace groups": func() (int, map[string]any) {
				return b.updatePort(t, b.portID, map[string]any{"security_groups": []string{b.spareID}})
			},
			"detach groups": func() (int, map[string]any) {
				return b.updatePort(t, b.portID, map[string]any{"security_groups": []string{}})
			},
			"unbind": func() (int, map[string]any) { return b.updatePort(t, b.portID, map[string]any{"device_id": ""}) },
		} {
			if status, body := call(); status != http.StatusConflict {
				t.Fatalf("%s while %s: %d %v", name, state, status, body)
			}
		}
		// What changes nothing is still accepted, and a group no deployed workload uses can change.
		if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": b.workloadID, "security_groups": []string{b.groupID}}); status != http.StatusOK {
			t.Fatalf("the same port again while %s: %d %v", state, status, body)
		}
		if status, body := b.addRule(t, b.spareID, map[string]any{"remote_ip_prefix": map[string]string{"DEPLOYING": "198.51.100.1", "RUNNING": "198.51.100.2", "STOPPING": "198.51.100.3", "FAILED": "198.51.100.4"}[state]}); status != http.StatusCreated {
			t.Fatalf("a rule of an unused group while %s: %d %v", state, status, body)
		}
	}
	b.setState(t, "STOPPED")
	if status, body := doJSON(t, b.server.handler, "DELETE", "/v2.0/security-group-rules/"+b.ruleID, b.token, nil); status != http.StatusNoContent {
		t.Fatalf("delete a rule once stopped: %d %v", status, body)
	}
	if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": ""}); status != http.StatusOK {
		t.Fatalf("unbind once stopped: %d %v", status, body)
	}
}

func TestBeforeTheDeployEverythingCanChange(t *testing.T) {
	b := newBoundPort(t, "10.96.0.0/29", "provider-in-force-2")
	if status, body := doJSON(t, b.server.handler, "DELETE", "/v2.0/security-group-rules/"+b.ruleID, b.token, nil); status != http.StatusNoContent {
		t.Fatalf("delete a rule: %d %v", status, body)
	}
	if status, body := b.updatePort(t, b.portID, map[string]any{"security_groups": []string{b.spareID}}); status != http.StatusOK {
		t.Fatalf("replace the groups: %d %v", status, body)
	}
	if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": ""}); status != http.StatusOK {
		t.Fatalf("unbind: %d %v", status, body)
	}
}

func TestAPortIsNotBoundToADeployedOrEndedWorkload(t *testing.T) {
	b := newBoundPort(t, "10.97.0.0/29", "provider-in-force-3")
	if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": ""}); status != http.StatusOK {
		t.Fatalf("unbind: %d %v", status, body)
	}
	for _, state := range []string{"DEPLOYING", "RUNNING", "STOPPING", "STOPPED", "FAILED", "COMPLETED"} {
		b.setState(t, state)
		if status, body := b.updatePort(t, b.portID, map[string]any{"device_id": b.workloadID}); status != http.StatusConflict {
			t.Fatalf("bind while %s: %d %v", state, status, body)
		}
	}
}

// The worker reads the port in DEPLOYING. A change and the move to that state wait for each other.
func TestAChangeWaitsForTheMoveToDeploying(t *testing.T) {
	b := newBoundPort(t, "10.98.0.0/29", "provider-in-force-4")
	ports, groups := neutron.NewPostgresPortRepository(b.server.pool), neutron.NewPostgresSecurityGroupRepository(b.server.pool)
	unbound := b.newPort(t, b.groupID)
	other := insertOpenWorkload(t, b.ctx, b.server.pool, "provider-in-force-5", b.projectID, "LEASED", 0, 0)
	for name, row := range map[string]struct {
		workloadID string
		call       func() error
		want       error
	}{
		"delete a rule": {b.workloadID, func() error { return groups.DeleteRule(b.ctx, b.ruleID, b.projectID) }, neutron.ErrRulesInForce},
		"replace groups": {b.workloadID, func() error {
			return groups.ReplacePortGroups(b.ctx, b.portID, b.projectID, []string{b.spareID})
		}, neutron.ErrRulesInForce},
		"unbind": {b.workloadID, func() error { _, err := ports.UnbindPort(b.ctx, b.portID, b.projectID); return err }, neutron.ErrRulesInForce},
		"bind":   {other, func() error { _, err := ports.BindPort(b.ctx, unbound, b.projectID, other); return err }, neutron.ErrWorkloadAlreadyDeployed},
	} {
		if _, err := b.server.pool.Exec(b.ctx, `UPDATE workloads SET state = 'LEASED' WHERE workload_id = $1`, row.workloadID); err != nil {
			t.Fatal(err)
		}
		err := afterWaiting(t, b.ctx, b.server.pool, func(tx pgx.Tx) {
			exec(t, b.ctx, tx, `UPDATE workloads SET state = 'DEPLOYING' WHERE workload_id = $1`, row.workloadID)
		}, row.call)
		if !errors.Is(err, row.want) {
			t.Fatalf("%s after the move: %v", name, err)
		}
	}
	// A rule change waits for a bind of a port that has the group, and then sees the workload.
	b2 := insertOpenWorkload(t, b.ctx, b.server.pool, "provider-in-force-6", b.projectID, "LEASED", 0, 0)
	spareRule := neutron.SecurityGroupRule{RuleID: uuid.NewString(), SecurityGroupID: b.spareID, ProjectID: b.projectID, Direction: "ingress", Protocol: "any", RemoteIPPrefix: "203.0.113.9/32"}
	port := b.newPort(t, b.spareID)
	err := afterWaiting(t, b.ctx, b.server.pool, func(tx pgx.Tx) {
		exec(t, b.ctx, tx, `SELECT 1 FROM neutron_security_groups WHERE security_group_id = $1 FOR SHARE`, b.spareID)
		exec(t, b.ctx, tx, `UPDATE neutron_ports SET workload_id = $2 WHERE port_id = $1`, port, b2)
		exec(t, b.ctx, tx, `UPDATE workloads SET state = 'DEPLOYING' WHERE workload_id = $1`, b2)
	}, func() error { _, err := groups.CreateRule(b.ctx, spareRule); return err })
	if !errors.Is(err, neutron.ErrRulesInForce) {
		t.Fatalf("a rule added while a port was bound: %v", err)
	}
}

func TestFieldsThatWouldWidenARuleOrLeaveAPortUnboundAreRefused(t *testing.T) {
	b := newBoundPort(t, "10.99.0.0/29", "provider-in-force-7")
	for name, extra := range map[string]map[string]any{
		"remote_group_id":         {"remote_group_id": b.spareID},
		"remote_address_group_id": {"remote_address_group_id": uuid.NewString()},
		"IPv6":                    {"ethertype": "IPv6"},
	} {
		if status, body := b.addRule(t, b.groupID, extra); status != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, status, body)
		}
	}
	if status, body := b.addRule(t, b.groupID, map[string]any{"remote_group_id": nil, "ethertype": "IPv4"}); status != http.StatusCreated {
		t.Fatalf("a client's empty fields: %d %v", status, body)
	}
	status, body := doJSON(t, b.server.handler, "POST", "/v2.0/ports", b.token, map[string]any{
		"port": map[string]any{"network_id": b.networkID, "subnet_id": b.subnetID, "device_id": uuid.NewString()},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("a port created with a device_id: %d %v", status, body)
	}
}

func TestASubnetIsAtMostASlash22(t *testing.T) {
	ctx, server := newTestServer(t, &fakeZoneLister{})
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, createTestProject(t, ctx, server.pool))
	networkID, _ := createNetworkAndSubnet(t, server, token, "10.100.0.0/22")
	for _, cidr := range []string{"10.101.0.0/21", "10.0.0.0/8", "10.102.0.0/30"} {
		if status, body := doJSON(t, server.handler, "POST", "/v2.0/subnets", token, map[string]any{
			"subnet": map[string]any{"network_id": networkID, "cidr": cidr},
		}); status != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", cidr, status, body)
		}
	}
}
