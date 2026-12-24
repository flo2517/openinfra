package attestobserve

import (
	"testing"

	"github.com/openinfra/network/internal/eventlog"
)

const abandonedJSON = `{"layout":2,"state":"STOPPED","stop_reason":"ABANDONED"}`

// ADR-039 Amendment 6: an abandoned lease's entry is found from the workload's
// spec. The Agent filed it under the spec's commitment, because the lease did not
// start in time, so the tenant names the same subject from its own spec.
func TestAnAbandonedLeaseIsFoundFromTheWorkloadsSpec(t *testing.T) {
	p := newSigner(t)
	spec := []byte(`{"workload":"w1","image":"nginx:1"}`)
	subject := AbandonedSubject("provider", spec)

	entry := eventlog.Sign(p, eventlog.SubjectProviderAttested, []byte(subject),
		1, eventlog.ZeroHash, "STOPPED", []byte(abandonedJSON),
		&eventlog.ChainAnchor{LeaseID: testLease, BlockHash: anchorHash})

	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "created", "created"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	opt := Options{Provider: p.PublicKey(), Genesis: testGenesis, Subject: subject}

	got, err := Observe([]eventlog.Entry{entry}, export, opt)
	if err != nil {
		t.Fatalf("the entry filed under the spec's commitment must be read: %v", err)
	}
	if got.StopReason != "ABANDONED" {
		t.Fatalf("stop reason = %q, want ABANDONED: %+v", got.StopReason, got)
	}
}

// Another spec names another subject, so it does not find this lease's entry.
func TestAnotherSpecNamesAnotherAbandonedSubject(t *testing.T) {
	a := AbandonedSubject("provider", []byte(`{"workload":"w1"}`))
	b := AbandonedSubject("provider", []byte(`{"workload":"w2"}`))
	if a == b {
		t.Fatal("two specs must not share an abandoned subject")
	}
}
