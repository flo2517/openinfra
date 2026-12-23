package blockchainbridge

import (
	"context"

	"github.com/openinfra/network/internal/tenantcall"
)

// TenantExportFormat names the export file's layout.
const TenantExportFormat = "openinfra-tenant-export/1"

// TenantExport is one lease's TENANT_REQUESTED reading at one finalized
// anchor, read from one node. observe takes it as the source of the tenant's
// calls: an export from a node the observer trusts, never the Control Plane.
type TenantExport struct {
	Format      string `json:"format"`
	RPC         string `json:"rpc"`
	Anchor      string `json:"anchor"`
	Lease       uint64 `json:"lease"`
	ScheduledAt uint32 `json:"scheduled_at"`
	Scope       string `json:"scope"`
	Answer      string `json:"answer"`
}

// ExportTenantRequested reads leaseID at the node's finalized head. bridge is
// the configured custodial account (zero when none is configured).
func (c *RPCClient) ExportTenantRequested(ctx context.Context, leaseID uint64, bridge tenantcall.Account) (TenantExport, error) {
	anchor, err := c.FinalizedHead(ctx)
	if err != nil {
		return TenantExport{}, err
	}
	reading, err := c.ReadTenantRequested(ctx, leaseID, anchor, bridge)
	if err != nil {
		return TenantExport{}, err
	}
	return TenantExport{
		Format:      TenantExportFormat,
		RPC:         c.endpoint,
		Anchor:      anchor,
		Lease:       leaseID,
		ScheduledAt: reading.ScheduledAt,
		Scope:       scopeName(reading.Scope),
		Answer:      answerName(reading.Answer),
	}, nil
}

func scopeName(s tenantcall.Scope) string {
	switch s {
	case tenantcall.ScopeTenantSigned:
		return "tenant-signed"
	case tenantcall.ScopeCustodial:
		return "custodial"
	default:
		return "not-verified"
	}
}

func answerName(a tenantcall.Answer) string {
	switch a {
	case tenantcall.AnswerHolds:
		return "holds"
	case tenantcall.AnswerFailed:
		return "failed"
	default:
		return "not-verified"
	}
}
