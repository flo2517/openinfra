package attestobserve

import (
	"strings"
	"testing"
)

const escrowNoticeJSON = `{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":1700000000,"state":"NOTICE"}`

// A NOTICE after RUNNING is a planned stop, not a state: the lease is still
// RUNNING, the notice is listed beside it, and a later STOPPED still counts.
func TestANoticeIsListedWithoutChangingTheState(t *testing.T) {
	p := newSigner(t)
	running := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"NOTICE", escrowNoticeJSON})
	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "active", "active"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	got, err := Observe(running, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "RUNNING" {
		t.Fatalf("a notice must not change the state: got %q", got.State)
	}
	if len(got.Notices) != 1 || got.Notices[0].Cause != "ESCROW_EXHAUSTED" || got.Notices[0].PlannedStopUnix != 1700000000 || got.Notices[0].Sequence != 2 {
		t.Fatalf("notices = %+v", got.Notices)
	}

	stopped := chainOf(p, testLease, anchorHash,
		[2]string{"RUNNING", verifiedRunningJSON}, [2]string{"NOTICE", escrowNoticeJSON}, [2]string{"STOPPED", stoppedJSON})
	got, err = Observe(stopped, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "STOPPED" || got.StopReason != "LEASE_COMPLETED" || got.Verdict != VerdictVerified {
		t.Fatalf("a stop after a notice must still show: %+v", got)
	}
}

// A LEASE_END notice names the block where the term ends, and only that.
func TestALeaseEndNoticeNamesItsBlock(t *testing.T) {
	p := newSigner(t)
	const leaseEnd = `{"cause":"LEASE_END","layout":2,"planned_stop_block":5000,"state":"NOTICE"}`
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"NOTICE", leaseEnd})
	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "active", "active"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Notices) != 1 || got.Notices[0].Cause != "LEASE_END" || got.Notices[0].PlannedStopBlock != 5000 {
		t.Fatalf("notices = %+v", got.Notices)
	}
	if got.Notices[0].Planned != "the lease's term ends at block 5000" {
		t.Fatalf("planned = %q", got.Notices[0].Planned)
	}
	if got.State != "RUNNING" {
		t.Fatalf("a notice must not change the state: %q", got.State)
	}
	if got.Notices[0].PlannedStopUnix != 0 {
		t.Fatal("a block notice carries no Unix time")
	}
}

// The escrow notice says its planned stop in words, with the Unix time and UTC.
func TestAnEscrowNoticeSaysWhenInWords(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"NOTICE", escrowNoticeJSON})
	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "active", "active"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	want := "planned stop at 2023-11-14T22:13:20Z (Unix 1700000000, the Agent's clock)"
	if len(got.Notices) != 1 || got.Notices[0].Planned != want {
		t.Fatalf("planned = %+v, want %q", got.Notices, want)
	}
}

// Only the canonical bytes the Agent writes are read, and only a known cause.
func TestANonCanonicalNoticeIsRefused(t *testing.T) {
	for _, bad := range []string{
		`{"cause":"ESCROW_EXHAUSTED","layout":2,"state":"NOTICE"}`,
		`{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":01700000000,"state":"NOTICE"}`,
		`{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":-1,"state":"NOTICE"}`,
		`{"cause":"A_GUESS","layout":2,"planned_stop_unix":1700000000,"state":"NOTICE"}`,
		`{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":1700000000,"state":"NOTICE","x":1}`,
		`{"cause":"ESCROW_EXHAUSTED","layout":2,"planned_stop_unix":1700000000.0,"state":"NOTICE"}`,
		`{"cause":"LEASE_END","layout":2,"planned_stop_unix":1700000000,"state":"NOTICE"}`,
		`{"cause":"LEASE_END","layout":2,"planned_stop_block":05000,"state":"NOTICE"}`,
		`{"cause":"LEASE_END","layout":2,"state":"NOTICE"}`,
		`{"cause":"LEASE_END","layout":2,"planned_stop_block":5000,"planned_stop_unix":1,"state":"NOTICE"}`,
	} {
		if _, err := DecodePayload([]byte(bad)); err == nil {
			t.Fatalf("non-canonical notice accepted: %s", bad)
		}
	}
	if _, err := DecodePayload([]byte(escrowNoticeJSON)); err != nil {
		t.Fatalf("the canonical notice must decode: %v", err)
	}
	if strings.Contains(escrowNoticeJSON, " ") {
		t.Fatal("the fixture must be canonical")
	}
}
