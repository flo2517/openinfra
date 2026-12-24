package attestobserve

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// activeExport is the chain's word for a lease that is still open: no end yet.
func activeExport(p testSigner) blockchainbridge.TenantExport {
	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "active", "active"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	export.EndReason, export.HeadEndReason = "none", "none"
	export.EndBlock, export.HeadEndBlock = "none", "none"
	return export
}

const refusedJSON = `{"layout":2,"reason":"OTHER","state":"REFUSED"}`

// A REFUSED entry is decoded only in its canonical form, with a known reason.
func TestARefusedEntryIsDecodedOnlyWhenCanonical(t *testing.T) {
	p, err := DecodePayload([]byte(refusedJSON))
	if err != nil || p.State != "REFUSED" || p.RefusedReason != "OTHER" {
		t.Fatalf("canonical REFUSED: %+v %v", p, err)
	}
	for _, raw := range []string{
		`{"layout":2,"reason":"SOMETHING_NEW","state":"REFUSED"}`,
		`{"layout":2,"reason":"NO_ROOM","state":"REFUSED"}`,
		`{"layout":2,"reason":"OTHER","state":"REFUSED","path":"/var/lib"}`,
		`{"layout":2,"state":"REFUSED"}`,
	} {
		if _, err := DecodePayload([]byte(raw)); err == nil {
			t.Fatalf("not canonical, must be refused: %s", raw)
		}
	}
}

// Each closed reason is read and shown with its own text, and nothing else.
func TestEveryRefusedReasonIsShownAsItsOwnText(t *testing.T) {
	seen := map[string]bool{}
	for reason := range RefusedReasons {
		text := refusedText(reason)
		if text == "" || seen[text] || (reason != "OTHER" && text == refusedText("OTHER")) {
			t.Fatalf("reason %s needs its own text: %q", reason, text)
		}
		seen[text] = true
	}
}

// A lease refused before it started reads as refused, not as a missing RUNNING only.
func TestARefusedLeaseWithNoRunningReadsAsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"REFUSED", refusedJSON})
	got, err := Observe(entries, activeExport(p), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "REFUSED" || got.Refusal == nil || got.Refusal.Reason != "OTHER" || got.Refusal.Sequence != 1 {
		t.Fatalf("want REFUSED with OTHER: %+v", got)
	}
	if got.Verdict == VerdictVerified {
		t.Fatalf("a refused lease is not verified")
	}
	joined := strings.Join(got.Reasons, "; ")
	if !strings.Contains(joined, "refused the lease (OTHER)") || strings.Contains(joined, "no RUNNING entry") {
		t.Fatalf("the reason must name the refusal: %q", joined)
	}
}

// REFUSED and RUNNING for one lease is never verified, whatever else passes.
func TestRefusedAndRunningForOneLeaseIsNotVerified(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash,
		[2]string{"REFUSED", refusedJSON}, [2]string{"RUNNING", verifiedRunningJSON})
	got, err := Observe(entries, activeExport(p), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict == VerdictVerified {
		t.Fatalf("REFUSED and RUNNING must not be verified: %+v", got)
	}
	if !strings.Contains(strings.Join(got.Reasons, "; "), "both a REFUSED and a RUNNING") {
		t.Fatalf("the reason must say so: %v", got.Reasons)
	}
}

// A refusal does not hide the other entries of the log: the rest is still read.
func TestARefusalDoesNotDropTheRestOfTheLog(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash,
		[2]string{"REFUSED", refusedJSON}, [2]string{"NOTICE", escrowNoticeJSON})
	got, err := Observe(entries, activeExport(p), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Notices) != 1 || got.Refusal == nil {
		t.Fatalf("the notice and the refusal must both be read: %+v", got)
	}
}

// A log that is not readable gives no refusal, and the error is returned, never a "not refused".
func TestAnUnreadableRefusalGivesNoVerdict(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"REFUSED", `{"layout":2,"reason":"OTHER","state":"REFUSED","x":1}`})
	if _, err := Observe(entries, activeExport(p), opts(p.PublicKey())); err == nil {
		t.Fatalf("an entry that is not canonical must be an error, not a reading")
	}
}
