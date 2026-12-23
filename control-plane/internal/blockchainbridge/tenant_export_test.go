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

// An anchor that is not the canonical block at its height is refused: no file
// is written from empty values.
func TestExportRefusesANonCanonicalAnchor(t *testing.T) {
	fk, _, _ := capturedFake(t, 301)
	fork := "0x" + strings.Repeat("ee", 32)
	fk.headers[fork] = fk.headers[fk.finalized]
	_, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, fork, fakeBridge, true)
	if err == nil || !strings.Contains(err.Error(), "not the canonical block") {
		t.Fatalf("a fork anchor must be refused, got %v", err)
	}
}

// An anchor above the finalized head is refused.
func TestExportRefusesAnAnchorAboveTheFinalizedHead(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	fk.finalized = "0x" + strings.Repeat("dd", 32)
	fk.headers[fk.finalized] = fk.headers[anchor]
	fk.headers[fk.finalized] = map[string]any{"number": "0x1"}
	_, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, true)
	if err == nil || !strings.Contains(err.Error(), "above the finalized head") {
		t.Fatalf("an anchor above the finalized head must be refused, got %v", err)
	}
}

// The zero account is not a bridge: it must be passed as none.
func TestExportRefusesAnAllZeroBridge(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	_, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, false)
	if err == nil || !strings.Contains(err.Error(), "all-zero bridge") {
		t.Fatalf("an all-zero bridge must be refused, got %v", err)
	}
}

// A lease with no readable record at the anchor is refused, not exported as
// empty values.
func TestExportRefusesALeaseWithNoRecord(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	delete(fk.storage, leaseStorageKey(4294967296))
	_, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, true)
	if err == nil {
		t.Fatal("a lease with no record must be refused, not exported")
	}
}
