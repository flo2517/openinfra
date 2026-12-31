package projects

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// QuotaQuerier is the part of a transaction that CheckQuotaIn needs: the transaction that inserts the row being
// counted, so the check and the insert commit together.
type QuotaQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// CheckQuotaIn is CheckQuota run inside the caller's transaction. It locks the project's quota row (FOR UPDATE, as a
// volume create does), so two creates in one project are counted one after the other, and the usage it counts is
// read after that lock. A project with no quota row is unbounded here, as in CheckQuota.
func CheckQuotaIn(ctx context.Context, q QuotaQuerier, projectID string, additional Usage) error {
	var quota Quota
	quota.ProjectID = projectID
	err := q.QueryRow(ctx, `SELECT max_cpu_millicores, max_ram_mb, max_storage_gb, max_workloads FROM project_quotas WHERE project_id = $1 FOR UPDATE`, projectID).
		Scan(&quota.MaxCPUMillicores, &quota.MaxRAMMB, &quota.MaxStorageGB, &quota.MaxWorkloads)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var committed Usage
	var workloadCount int64
	err = q.QueryRow(ctx, `
		SELECT
			COALESCE(SUM(w.reserved_cpu_millicores), 0),
			COALESCE(SUM(w.reserved_ram_mb), 0),
			COALESCE(SUM(w.reserved_storage_gb), 0)
				+ (SELECT COALESCE(SUM(size_gb), 0) FROM cinder_volumes WHERE project_id = $1 AND deleted_at IS NULL),
			COUNT(*)
		FROM workloads w
		WHERE w.project_id = $1 AND `+HoldsQuotaSQL,
		projectID, OpenWorkloadStates).
		Scan(&committed.CPUMillicores, &committed.RAMMB, &committed.StorageGB, &workloadCount)
	if err != nil {
		return err
	}
	committed.Workloads = int32(workloadCount)
	return quotaCheck(quota, committed, additional)
}
