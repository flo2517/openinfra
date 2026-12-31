package neutron

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/openstackapi/createkey"
	"github.com/openinfra/network/internal/openstackapi/osauth"
	"github.com/openinfra/network/internal/projects"
)

// defaultNetworkObjectCap is the cap of a project with no quota row, and the default of the column (migration 000051).
const defaultNetworkObjectCap = 500

// quotaNetworkObjects is the dimension name a refusal reports: networks, subnets, ports, security groups and rules
// together, counted per project.
const quotaNetworkObjects = "network_objects"

// reserveNetworkObject refuses one more networking object of the project when the project is at its cap. The count
// runs under a lock on the project's own row, so every create sees the others' objects, with or without a quota
// row; the caller's transaction makes a refusal leave nothing behind. A project with no quota row gets the default
// cap: a missing row does not lift it. NO KEY UPDATE lets inserts that only reference the project go on.
func reserveNetworkObject(ctx context.Context, q createkey.Querier, projectID string) error {
	if _, err := q.Exec(ctx, `SELECT 1 FROM projects WHERE project_id = $1 FOR NO KEY UPDATE`, projectID); err != nil {
		return err
	}
	var limit, used int64
	err := q.QueryRow(ctx, `SELECT max_network_objects FROM project_quotas WHERE project_id = $1`, projectID).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		limit = defaultNetworkObjectCap
	} else if err != nil {
		return err
	}
	// The rules of a deleted group stay in the table, where the project can no longer list them: they don't count.
	err = q.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM neutron_networks WHERE project_id = $1 AND deleted_at IS NULL)
		     + (SELECT count(*) FROM neutron_subnets WHERE project_id = $1 AND deleted_at IS NULL)
		     + (SELECT count(*) FROM neutron_ports WHERE project_id = $1 AND deleted_at IS NULL)
		     + (SELECT count(*) FROM neutron_security_groups WHERE project_id = $1 AND deleted_at IS NULL)
		     + (SELECT count(*) FROM neutron_security_group_rules r
		          JOIN neutron_security_groups g ON g.security_group_id = r.security_group_id
		         WHERE g.project_id = $1 AND g.deleted_at IS NULL)`, projectID).Scan(&used)
	if err != nil {
		return err
	}
	if used+1 > limit {
		return projects.NewQuotaExceededError(quotaNetworkObjects, used+1, limit)
	}
	return nil
}

// inTx runs fn in one transaction on the pool, for an unkeyed create that must hold the project's lock.
func inTx(ctx context.Context, pool *pgxpool.Pool, fn func(q createkey.Querier) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// writeCapRefusal answers a create refused at the project's cap, and reports whether it did.
func writeCapRefusal(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, projects.ErrQuotaExceeded) {
		return false
	}
	dimension, requested, limit, _ := projects.QuotaErrorDetail(err)
	osauth.WriteError(w, http.StatusForbidden, "Forbidden", "Quota exceeded for "+dimension+": requested would total more than the configured limit of "+
		strconv.FormatInt(limit, 10)+" (requested total "+strconv.FormatInt(requested, 10)+").")
	return true
}
