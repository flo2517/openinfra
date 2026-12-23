package blockchainbridge

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

// The export of the captured completion answers holds, consumer-signed, at the
// anchor it was asked for, and names the node's host only.
func TestExportOfTheCapturedCompletionHolds(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	c := fakeClient(t, fk)
	got, err := c.ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, true)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(c.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != TenantExportFormat || got.Anchor != anchor || got.Host != u.Host {
		t.Fatalf("export names the wrong format, anchor or host: %+v", got)
	}
	if got.Lease != "4294967296" || got.ScheduledAt != "284" || got.TerminalBlock != "301" {
		t.Fatalf("lease, schedule or terminal block differ: %+v", got)
	}
	if got.Answer != "holds" || got.Scope != "consumer-signed" || got.State != "completed" {
		t.Fatalf("want holds, consumer-signed, completed; got %+v", got)
	}
	if got.Bridge != "none" {
		t.Fatalf("no bridge configured must be written as none, got %q", got.Bridge)
	}
	if strings.Contains(got.Host, "/") || strings.Contains(got.Host, "?") {
		t.Fatalf("the host must carry no path or query: %q", got.Host)
	}
}

// A lease completed by someone other than the consumer exports as
// completed-by-other, exactly, and does not fail the lease.
func TestExportOfAnotherCompletionIsCompletedByOther(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 284)
	got, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Answer != "completed-by-other" {
		t.Fatalf("a terminal block without the consumer's completion must read completed-by-other, got %q", got.Answer)
	}
}
