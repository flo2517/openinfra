// Package provider implements the OpenInfra Terraform provider (ADR-062 §7).
package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// Provider is the OpenInfra provider. It holds no state of its own: every
// value it acts on comes from the tenant's configuration, and nothing is
// stored on an OpenInfra server (ADR-062 §7, "Where state lives").
type Provider struct {
	version string
}

// New returns the provider factory that Terraform calls.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &Provider{version: version}
	}
}

func (p *Provider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "openinfra"
	resp.Version = p.version
}

// Schema has no provider-level arguments in this slice: the wallet, chain
// and mailboxes are per-resource, so a state file never ties them together.
func (p *Provider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{Description: "OpenInfra tenant provider. Signs with the tenant's own wallet; no Control Plane in the path."}
}

// Configure is a no-op: the provider has no client to build yet.
func (p *Provider) Configure(_ context.Context, _ provider.ConfigureRequest, _ *provider.ConfigureResponse) {
}

func (p *Provider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewWorkloadResource}
}

func (p *Provider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}
