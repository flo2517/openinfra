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

// The export says which call ended the lease, and says so when the chain kept
// no reason (a runtime before version 45). A reason it doesn't know is refused.
func TestExportSaysWhyTheLeaseEnded(t *testing.T) {
	const lease = 4294967296
	for value, want := range map[string]string{
		"":             "not-recorded none",
		"0x002d010000": "tenant-stopped 301",
		"0x012d010000": "provider-closed 301",
		"0x022d010000": "term-over 301",
		"0x032d010000": "governance-ruling 301",
		"0x042d010000": "cancelled-before-start 301",
		"0x052d010000": "abandoned-before-start 301",
		"0x062d010000": "refused",
		"0x002d0100":   "refused",
	} {
		fk, anchor, _ := capturedFake(t, 301)
		if value != "" {
			fk.storage[LeaseEndsStorageKey(lease)] = value
		}
		got, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), lease, anchor, fakeBridge, true)
		if want == "refused" {
			if err == nil {
				t.Fatalf("%s must be refused", value)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got.EndReason+" "+got.EndBlock != want || got.HeadEndReason+" "+got.HeadEndBlock != want {
			t.Fatalf("%s: want %s at the anchor and the head, got %+v", value, want, got)
		}
	}
}

// A cancel or an abandonment removes the scheduling record. The lease's start
// still names its scheduling block.
func TestExportFindsTheScheduleOfAnAbandonedLease(t *testing.T) {
	fk, anchor, _ := capturedFake(t, 301)
	delete(fk.storage, ScheduledLeasesStorageKey(4294967296))
	got, err := fakeClient(t, fk).ExportTenantRequested(context.Background(), 4294967296, anchor, fakeBridge, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScheduledAt != "284" || got.Scope != "consumer-signed" {
		t.Fatalf("want the scheduling call of block 284: %+v", got)
	}
}
