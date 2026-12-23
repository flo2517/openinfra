package blockchainbridge

import (
	"context"
	"testing"
)

// The export of the captured completion answers holds, tenant-signed, at the
// finalized head, and names the node it read from.
func TestExportOfTheCapturedCompletionHolds(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	c := fakeClient(t, fk)
	got, err := c.ExportTenantRequested(context.Background(), 4294967296, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != TenantExportFormat || got.Anchor != anchor || got.RPC != c.endpoint {
		t.Fatalf("export names the wrong format, anchor or node: %+v", got)
	}
	if got.Answer != "holds" || got.Scope != "tenant-signed" || got.ScheduledAt != 284 {
		t.Fatalf("want holds, tenant-signed, scheduled 284; got %+v", got)
	}
}

// A lease whose terminal block holds no completion exports as failed, never holds.
func TestExportOfAFailedLeaseIsNotHolds(t *testing.T) {
	fk, _, _ := capturedFake(t, 284)
	got, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, fakeBridge)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer == "holds" {
		t.Fatalf("a terminal block without the consumer's completion must not export as holds: %+v", got)
	}
}
