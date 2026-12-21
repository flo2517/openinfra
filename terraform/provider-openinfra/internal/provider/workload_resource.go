package provider

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// errNotYetImplemented marks the apply path. The schema and the secret
// guards land first, so the plan and state shape can be reviewed before any
// request is signed.
var errNotYetImplemented = errors.New("openinfra_workload: the apply path is not implemented in this slice (ADR-062 Stage E); plan and schema only")

// WorkloadResource is openinfra_workload: one lease per instance (ADR-062 §7).
type WorkloadResource struct{}

var _ resource.Resource = (*WorkloadResource)(nil)

func NewWorkloadResource() resource.Resource {
	return &WorkloadResource{}
}

func (r *WorkloadResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_workload"
}

// Schema lists only public or tenant-chosen values. The wallet is a file
// path, never its contents, so the seed cannot reach state or plan output.
func (r *WorkloadResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "One OpenInfra lease for one workload, signed by the tenant's wallet.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "The workload id (a UUID), assigned by the provider.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"wallet_path": schema.StringAttribute{
				Required:    true,
				Description: "Path to the tenant's wallet file. Only the path is stored, never the seed.",
			},
			"chain": schema.StringAttribute{
				Required:    true,
				Description: "Chain JSON-RPC endpoint. Loopback unless the tenant accepts the remote-RPC risk (ADR-062 §4).",
			},
			"mailboxes": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "Mailbox locators, at most two (ADR-045 §4).",
			},
			"image": schema.StringAttribute{
				Required:    true,
				Description: "OCI image reference.",
			},
			"cpu_millicores": schema.Int64Attribute{
				Required:      true,
				Description:   "CPU requirement in millicores.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"ram_mb": schema.Int64Attribute{
				Required:      true,
				Description:   "RAM requirement in MB.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"storage_gb": schema.Int64Attribute{
				Required:      true,
				Description:   "Storage requirement in GB.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"duration_blocks": schema.Int64Attribute{
				Required:      true,
				Description:   "Lease term in blocks.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"zone": schema.StringAttribute{
				Optional:      true,
				Description:   "Required zone; empty means no constraint.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"lease_id": schema.Int64Attribute{
				Computed:      true,
				Description:   "The lease id, read from finalized chain state.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"spec_hash": schema.StringAttribute{
				Computed:      true,
				Description:   "The spec commitment (hex).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *WorkloadResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("openinfra_workload create", errNotYetImplemented.Error())
}

func (r *WorkloadResource) Read(_ context.Context, _ resource.ReadRequest, _ *resource.ReadResponse) {
	// Nothing to refresh until Create can produce a lease.
}

func (r *WorkloadResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("openinfra_workload update", errNotYetImplemented.Error())
}

func (r *WorkloadResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("openinfra_workload delete", errNotYetImplemented.Error())
}
