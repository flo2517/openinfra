package neutron

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/openinfra/network/internal/openstackapi/createkey"
	"github.com/openinfra/network/internal/projects"
)

// The Agent gets a port's address and rules once, with the deploy: nothing changes them on a running workload. A
// change made later would be stored and shown, and not applied. So it is refused, and what the API lists for a
// running workload is what its Agent was given.
var (
	// ErrRulesInForce refuses a change to the port, the groups or the rules of a workload that may be running.
	ErrRulesInForce = errors.New("a workload that uses this was already deployed, and its rules cannot change while it runs: stop it first")
	// ErrWorkloadAlreadyDeployed refuses a port bound after the workload's rules were read.
	ErrWorkloadAlreadyDeployed = errors.New("the workload is already deployed or has ended: a port can only be bound before the deploy")
)

// beforeDeployStates are the states in which the worker has not read the workload's port yet. It reads it in
// DEPLOYING, so a change committed under a lock on the workload's row, while that row is in one of these, is seen.
var beforeDeployStates = []string{"REQUESTED", "SCHEDULING", "LEASE_PENDING", "LEASED"}

// deployedStates, given to projects.HoldsQuotaSQL, select the workloads that may be running: these, and a failed or
// stopped one whose lease is still open.
var deployedStates = []string{"DEPLOYING", "RUNNING", "STOPPING"}

// Every change below takes its row locks in this order: the project, the port, the groups, the workloads. The lock on
// a workload's row makes its move to DEPLOYING wait for the change, or the change see that move.

// lockWorkloadBeforeDeploy locks the workload's row and refuses one that is past the point where its port is read.
func lockWorkloadBeforeDeploy(ctx context.Context, q createkey.Querier, workloadID string) error {
	var before bool
	err := q.QueryRow(ctx, `SELECT w.state = ANY($2) FROM workloads w WHERE w.workload_id = $1 FOR SHARE`, workloadID, beforeDeployStates).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrWorkloadNotOwned
	}
	if err != nil {
		return err
	}
	if !before {
		return ErrWorkloadAlreadyDeployed
	}
	return nil
}

// refuseIfDeployed locks the rows of the workloads that selectIDs names (its parameter is $1) and refuses when one of
// them may be running.
func refuseIfDeployed(ctx context.Context, q createkey.Querier, selectIDs, id string) error {
	rows, err := q.Query(ctx, `SELECT `+projects.HoldsQuotaSQL+` FROM workloads w WHERE w.workload_id IN (`+selectIDs+`) ORDER BY w.workload_id FOR SHARE`, id, deployedStates)
	if err != nil {
		return err
	}
	defer rows.Close()
	inForce := false
	for rows.Next() {
		var deployed bool
		if err := rows.Scan(&deployed); err != nil {
			return err
		}
		inForce = inForce || deployed
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if inForce {
		return ErrRulesInForce
	}
	return nil
}

// lockGroupForRuleChange locks the group, so no port with it is attached or bound meanwhile, and refuses when a
// workload that uses it may be running.
func lockGroupForRuleChange(ctx context.Context, q createkey.Querier, groupID, projectID string) error {
	var lockedID string
	err := q.QueryRow(ctx, `SELECT security_group_id FROM neutron_security_groups WHERE security_group_id = $1 AND project_id = $2 AND deleted_at IS NULL FOR UPDATE`, groupID, projectID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSecurityGroupNotFound
	}
	if err != nil {
		return err
	}
	return refuseIfDeployed(ctx, q, `
		SELECT p.workload_id FROM neutron_port_security_groups psg
		JOIN neutron_ports p ON p.port_id = psg.port_id
		WHERE psg.security_group_id = $1 AND p.deleted_at IS NULL AND p.workload_id IS NOT NULL`, groupID)
}

// refusePortInForce refuses a change to the port of a workload that may be running. The caller holds the port's row.
func refusePortInForce(ctx context.Context, q createkey.Querier, portID string) error {
	return refuseIfDeployed(ctx, q, `SELECT p.workload_id FROM neutron_ports p WHERE p.port_id = $1 AND p.workload_id IS NOT NULL`, portID)
}

// lockPort locks a live port of the project and returns the workload it is bound to, nil for none.
func lockPort(ctx context.Context, q createkey.Querier, portID, projectID string) (*string, error) {
	var workloadID *string
	err := q.QueryRow(ctx, `SELECT workload_id FROM neutron_ports WHERE port_id = $1 AND project_id = $2 AND deleted_at IS NULL FOR UPDATE`, portID, projectID).Scan(&workloadID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrPortNotFound
	}
	return workloadID, err
}
