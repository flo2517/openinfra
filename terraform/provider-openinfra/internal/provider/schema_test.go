package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// ADR-062 §7, guard 1: a secret-named attribute must be write-only or
// sensitive, and the schema must hold no seed or key attribute at all.
func TestSecretNamedAttributesAreWriteOnlyOrSensitive(t *testing.T) {
	res := NewWorkloadResource()
	var resp resource.SchemaResponse
	res.Schema(context.Background(), resource.SchemaRequest{}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %v", resp.Diagnostics)
	}
	secretLike := []string{"secret", "password", "passphrase", "token", "seed", "private", "key"}
	for name, attr := range resp.Schema.Attributes {
		if !anyContains(name, secretLike) {
			continue
		}
		switch a := attr.(type) {
		case schema.StringAttribute:
			if !a.Sensitive && !a.WriteOnly {
				t.Errorf("attribute %q is secret-named but neither sensitive nor write-only", name)
			}
		default:
			t.Errorf("attribute %q is secret-named and not a string attribute, so it cannot be guarded", name)
		}
	}
	if _, ok := resp.Schema.Attributes["wallet_path"]; !ok {
		t.Fatal("wallet_path is missing: the wallet is referenced by path, never by content")
	}
	for _, forbidden := range []string{"passphrase", "wallet_key", "seed", "salt"} {
		if _, ok := resp.Schema.Attributes[forbidden]; ok {
			t.Errorf("attribute %q would put a secret or a blinding value in state", forbidden)
		}
	}
	if _, ok := resp.Schema.Attributes["wallet"]; ok {
		t.Fatal("a wallet attribute would put the seed or its contents in state")
	}
}

func TestWorkloadResourceTypeName(t *testing.T) {
	res := NewWorkloadResource()
	var resp resource.MetadataResponse
	res.Metadata(context.Background(), resource.MetadataRequest{ProviderTypeName: "openinfra"}, &resp)
	if resp.TypeName != "openinfra_workload" {
		t.Fatalf("type name %q", resp.TypeName)
	}
}

func anyContains(name string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(name, needle) {
			return true
		}
	}
	return false
}
