package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// Drift and destroy rely on this split: a lease that runs or is about to run
// must not be treated as ended, or a fresh Create would be removed at once.
func TestLeaseEndedOnlyForEndedStates(t *testing.T) {
	cases := map[byte]bool{
		leaseStateCreated:   false,
		leaseStateActive:    false,
		leaseStateCompleted: true,
		leaseStateExpired:   true,
		leaseStateDisputed:  true,
		9:                   false,
	}
	for state, want := range cases {
		if got := leaseEnded(state); got != want {
			t.Fatalf("leaseEnded(%d) = %v, want %v", state, got, want)
		}
	}
}

// Import must refuse with an error, so no half-filled state reaches a plan.
func TestImportIsRefused(t *testing.T) {
	r := &WorkloadResource{}
	resp := &resource.ImportStateResponse{}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "1"}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("import was accepted; it must be refused")
	}
}
