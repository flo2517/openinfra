package attestobserve

import (
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
)

const governanceJSON = `{"layout":2,"state":"STOPPED","stop_reason":"GOVERNANCE"}`

func ended(export *blockchainbridge.TenantExport, state, reason, block string) {
	export.State, export.HeadState = state, state
	export.EndReason, export.EndBlock, export.HeadEndReason, export.HeadEndBlock = reason, block, reason, block
}

// abandoned signs the one entry an Agent writes for a lease it abandoned, and
// the export of that lease.
func abandoned(p testSigner, subject string) ([]eventlog.Entry, blockchainbridge.TenantExport, Options) {
	entry := eventlog.Sign(p, eventlog.SubjectProviderAttested, []byte(subject), 1, eventlog.ZeroHash,
		"STOPPED", []byte(abandonedJSON), &eventlog.ChainAnchor{LeaseID: testLease, BlockHash: anchorHash})
	export := goodExport(p.PublicKey())
	ended(&export, "created", "abandoned-before-start", "90")
	export.TerminalBlock, export.HeadTerminalBlock, export.Answer = "none", "none", "not-verified"
	return []eventlog.Entry{entry}, export, Options{Provider: p.PublicKey(), Genesis: testGenesis, Subject: subject}
}

var specSubject = "provider:0x" + strings.Repeat("33", 32)

// ADR-039 Amendment 8: ABANDONED passes on the chain's own word, and the log of
// a lease that never started misses no RUNNING entry.
func TestAnAbandonedLeaseIsVerifiedByTheChain(t *testing.T) {
	entries, export, opt := abandoned(newSigner(t), specSubject)
	got, err := Observe(entries, export, opt)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNeverStarted || got.Verdict == VerdictVerified || got.WhoAsked != NotStartedInTime || got.LeaseEnd != "abandoned-before-start at block 90" {
		t.Fatalf("want never started, nobody asked: %+v", got)
	}
}

func TestAnAbandonedLabelNeedsTheChainsWord(t *testing.T) {
	for name, change := range map[string]func(*blockchainbridge.TenantExport){
		"the tenant cancelled it":   func(e *blockchainbridge.TenantExport) { ended(e, "created", "cancelled-before-start", "90") },
		"no reason on chain":        func(e *blockchainbridge.TenantExport) { ended(e, "created", "none", "none") },
		"ended before version 45":   func(e *blockchainbridge.TenantExport) { ended(e, "expired", "not-recorded", "none") },
		"ended after the anchor":    func(e *blockchainbridge.TenantExport) { ended(e, "created", "abandoned-before-start", "101") },
		"the tenant didn't sign":    func(e *blockchainbridge.TenantExport) { e.Scope = "custodial" },
		"the spec is another one's": func(e *blockchainbridge.TenantExport) { e.ResourceHash = "0x" + strings.Repeat("44", 32) },
	} {
		entries, export, opt := abandoned(newSigner(t), specSubject)
		change(&export)
		got, err := Observe(entries, export, opt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Verdict != VerdictNotVerified || len(got.Reasons) == 0 {
			t.Fatalf("%s: want not verified with a reason: %+v", name, got)
		}
	}
}

func TestAGovernanceStopNeedsTheRulingOnChain(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", governanceJSON})
	for reason, want := range map[string]string{
		"governance-ruling": VerdictVerified, "tenant-stopped": VerdictNotVerified,
		"provider-closed": VerdictNotVerified, "not-recorded": VerdictNotVerified,
	} {
		export := goodExport(p.PublicKey())
		export.Answer = "completed-by-other"
		block := "50"
		if reason == "not-recorded" {
			block = "none"
		}
		ended(&export, "completed", reason, block)
		got, err := Observe(entries, export, opts(p.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		if got.Verdict != want {
			t.Fatalf("%s: want %s, got %+v", reason, want, got)
		}
	}
}

// The chain writes the reason once, so the anchor and the head can't disagree.
func TestAnEndThatDiffersAtTheHeadIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	for name, change := range map[string]func(*blockchainbridge.TenantExport){
		"another reason": func(e *blockchainbridge.TenantExport) { e.HeadEndReason = "provider-closed" },
		"another block":  func(e *blockchainbridge.TenantExport) { e.HeadEndBlock = "51" },
		"gone":           func(e *blockchainbridge.TenantExport) { e.HeadEndReason, e.HeadEndBlock = "none", "none" },
		"missing at the anchor": func(e *blockchainbridge.TenantExport) {
			e.EndReason, e.EndBlock = "none", "none"
		},
	} {
		export := goodExport(p.PublicKey())
		change(&export)
		if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

// A provider that claims a workload for a lease the chain never saw start is
// not verified, under the spec's subject or the workload's, whatever else the
// log says.
func TestAClaimedRunOfALeaseThatNeverStartedIsNotVerified(t *testing.T) {
	const notice = `{"cause":"LEASE_END","layout":2,"planned_stop_block":500,"state":"NOTICE"}`
	for name, steps := range map[string][][2]string{
		"running, then abandoned":  {{"RUNNING", verifiedRunningJSON}, {"STOPPED", abandonedJSON}},
		"abandoned, then running":  {{"STOPPED", abandonedJSON}, {"RUNNING", verifiedRunningJSON}},
		"running, then completed":  {{"RUNNING", verifiedRunningJSON}, {"STOPPED", stoppedJSON}},
		"running only":             {{"RUNNING", verifiedRunningJSON}},
		"a notice, then abandoned": {{"NOTICE", notice}, {"STOPPED", abandonedJSON}},
	} {
		for _, subject := range []string{specSubject, testSubject} {
			for _, reason := range []string{"abandoned-before-start", "cancelled-before-start"} {
				p := newSigner(t)
				_, export, opt := abandoned(p, subject)
				ended(&export, "created", reason, "90")
				var entries []eventlog.Entry
				prev := eventlog.ZeroHash
				for i, s := range steps {
					e := eventlog.Sign(p, eventlog.SubjectProviderAttested, []byte(subject), uint64(i+1), prev,
						s[0], []byte(s[1]), &eventlog.ChainAnchor{LeaseID: testLease, BlockHash: anchorHash})
					entries, prev = append(entries, e), e.EventID
				}
				got, err := Observe(entries, export, opt)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got.Verdict != VerdictNotVerified {
					t.Fatalf("%s (%s, %s): want not verified, got %+v", name, subject, reason, got)
				}
			}
		}
	}
}

// The consumer's request can sit in the block that ended the lease and have
// failed there. The reason the chain recorded decides who asked.
func TestWhoAskedFollowsTheRecordedReason(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	for reason, want := range map[string][2]string{
		"tenant-stopped":    {"consumer-signed", VerdictVerified},
		"not-recorded":      {"consumer-signed", VerdictVerified},
		"provider-closed":   {"completed-by-other", VerdictNotVerified},
		"governance-ruling": {"completed-by-other", VerdictNotVerified},
	} {
		export := goodExport(p.PublicKey())
		block := "50"
		if reason == "not-recorded" {
			block = "none"
		}
		ended(&export, "completed", reason, block)
		got, err := Observe(entries, export, opts(p.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		if got.WhoAsked != want[0] || got.Verdict != want[1] {
			t.Fatalf("%s: want %v, got %q, %q", reason, want, got.WhoAsked, got.Verdict)
		}
	}
}
