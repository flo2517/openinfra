package neutron_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/openstackapi/neutron"
)

// afterWaiting runs hold in a transaction, starts call, checks that call waits for that transaction, commits it, and
// returns what call answered.
func afterWaiting(t *testing.T, ctx context.Context, pool *pgxpool.Pool, hold func(pgx.Tx), call func() error) error {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	hold(tx)
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		t.Fatalf("the call did not wait for the open transaction: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the call still waits after the commit")
		return nil
	}
}

func exec(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteSubnetWaitsForAPortBeingCreated(t *testing.T) {
	ctx, server := newTestServer(t, nil)
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	networkID, subnetID := createNetworkAndSubnet(t, server, token, "10.91.0.0/24")
	networks := neutron.NewPostgresNetworkRepository(server.pool)
	// The id in another spelling names the same subnet, and must take the same lock.
	err := afterWaiting(t, ctx, server.pool, func(tx pgx.Tx) {
		exec(t, ctx, tx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, subnetID)
		exec(t, ctx, tx, `INSERT INTO neutron_ports (port_id, network_id, subnet_id, project_id, fixed_ip) VALUES ($1,$2,$3,$4,'10.91.0.9')`, uuid.NewString(), networkID, subnetID, projectID)
	}, func() error { return networks.DeleteSubnet(ctx, strings.ToUpper(subnetID), projectID) })
	if !errors.Is(err, neutron.ErrSubnetHasPorts) {
		t.Fatalf("delete after a port was created: %v", err)
	}
}

func TestSecurityGroupDeleteAndAttachWaitForEachOther(t *testing.T) {
	ctx, server := newTestServer(t, nil)
	projectID := createTestProject(t, ctx, server.pool)
	token := mintProjectScopedToken(t, ctx, server.pool, server.users, projectID)
	_, subnetID := createNetworkAndSubnet(t, server, token, "10.92.0.0/24")
	var networkID string
	if err := server.pool.QueryRow(ctx, `SELECT network_id FROM neutron_subnets WHERE subnet_id = $1`, subnetID).Scan(&networkID); err != nil {
		t.Fatal(err)
	}
	port, err := neutron.NewPostgresPortRepository(server.pool).CreatePort(ctx, neutron.Port{PortID: uuid.NewString(), NetworkID: networkID, SubnetID: subnetID, ProjectID: projectID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	groups := neutron.NewPostgresSecurityGroupRepository(server.pool)
	var ids []string
	for _, name := range []string{"a", "b"} {
		group, err := groups.CreateSecurityGroup(ctx, neutron.SecurityGroup{SecurityGroupID: uuid.NewString(), ProjectID: projectID, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, group.SecurityGroupID)
	}

	err = afterWaiting(t, ctx, server.pool, func(tx pgx.Tx) {
		exec(t, ctx, tx, `SELECT 1 FROM neutron_security_groups WHERE security_group_id = $1 FOR SHARE`, ids[0])
		exec(t, ctx, tx, `INSERT INTO neutron_port_security_groups (port_id, security_group_id) VALUES ($1, $2)`, port.PortID, ids[0])
	}, func() error { return groups.DeleteSecurityGroup(ctx, ids[0], projectID) })
	if !errors.Is(err, neutron.ErrSecurityGroupInUse) {
		t.Fatalf("delete after an attach: %v", err)
	}

	// A port created with a group waits for a delete of that group, and is then refused.
	extra, err := groups.CreateSecurityGroup(ctx, neutron.SecurityGroup{SecurityGroupID: uuid.NewString(), ProjectID: projectID, Name: "c"})
	if err != nil {
		t.Fatal(err)
	}
	err = afterWaiting(t, ctx, server.pool, func(tx pgx.Tx) {
		exec(t, ctx, tx, `UPDATE neutron_security_groups SET deleted_at = now() WHERE security_group_id = $1`, extra.SecurityGroupID)
	}, func() error {
		_, err := neutron.NewPostgresPortRepository(server.pool).CreatePort(ctx, neutron.Port{PortID: uuid.NewString(), NetworkID: networkID, SubnetID: subnetID, ProjectID: projectID}, []string{extra.SecurityGroupID})
		return err
	})
	if !errors.Is(err, neutron.ErrSecurityGroupNotFound) {
		t.Fatalf("a port created while its group was deleted: %v", err)
	}

	// Two replaces of one port: the second one's set is the port's set, not the two together.
	err = afterWaiting(t, ctx, server.pool, func(tx pgx.Tx) {
		exec(t, ctx, tx, `SELECT 1 FROM neutron_ports WHERE port_id = $1 FOR UPDATE`, port.PortID)
		exec(t, ctx, tx, `DELETE FROM neutron_port_security_groups WHERE port_id = $1`, port.PortID)
		exec(t, ctx, tx, `INSERT INTO neutron_port_security_groups (port_id, security_group_id) VALUES ($1, $2)`, port.PortID, ids[0])
	}, func() error {
		return groups.ReplacePortGroups(ctx, port.PortID, projectID, []string{ids[1], strings.ToUpper(ids[1])})
	})
	if err != nil {
		t.Fatal(err)
	}
	if attached, err := groups.ListGroupIDsForPort(ctx, port.PortID); err != nil || !slices.Equal(attached, ids[1:]) {
		t.Fatalf("attached %v, want %v (%v)", attached, ids[1:], err)
	}

	err = afterWaiting(t, ctx, server.pool, func(tx pgx.Tx) {
		exec(t, ctx, tx, `UPDATE neutron_security_groups SET deleted_at = now() WHERE security_group_id = $1`, ids[0])
	}, func() error { return groups.ReplacePortGroups(ctx, port.PortID, projectID, ids) })
	if !errors.Is(err, neutron.ErrSecurityGroupNotFound) {
		t.Fatalf("attach after a delete: %v", err)
	}
}
