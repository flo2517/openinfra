package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// Update refuses every change, so every argument that can change must be
// planned as a replacement. Otherwise terraform plans an in-place update and
// apply fails on it. An argument without RequiresReplace fails this test.
func TestEveryWritableArgumentForcesReplacement(t *testing.T) {
	var resp resource.SchemaResponse
	NewWorkloadResource().Schema(context.Background(), resource.SchemaRequest{}, &resp)

	for name, attr := range resp.Schema.Attributes {
		if !attributeIsWritable(attr) {
			continue
		}
		if !hasRequiresReplace(attr) {
			t.Errorf("argument %q can change in place, but Update refuses every change: add RequiresReplace", name)
		}
	}
}

func attributeIsWritable(attr schema.Attribute) bool {
	return attr.IsRequired() || attr.IsOptional()
}

func hasRequiresReplace(attr schema.Attribute) bool {
	var modifiers []any
	switch a := attr.(type) {
	case schema.StringAttribute:
		for _, m := range a.PlanModifiers {
			modifiers = append(modifiers, m)
		}
	case schema.Int64Attribute:
		for _, m := range a.PlanModifiers {
			modifiers = append(modifiers, m)
		}
	case schema.BoolAttribute:
		for _, m := range a.PlanModifiers {
			modifiers = append(modifiers, m)
		}
	case schema.ListAttribute:
		for _, m := range a.PlanModifiers {
			modifiers = append(modifiers, m)
		}
	default:
		return false
	}
	for _, m := range modifiers {
		if d, ok := m.(interface{ Description(context.Context) string }); ok &&
			strings.Contains(d.Description(context.Background()), "destroy and recreate") {
			return true
		}
	}
	return false
}
