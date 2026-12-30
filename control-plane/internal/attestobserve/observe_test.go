package attestobserve

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
)

type testSigner struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newSigner(t *testing.T) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{public: pub, private: priv}
}

func (s testSigner) PublicKey() [32]byte {
	var k [32]byte
	copy(k[:], s.public)
	return k
}

func (s testSigner) Sign(payload []byte) [64]byte {
	var sig [64]byte
	copy(sig[:], ed25519.Sign(s.private, payload))
	return sig
}

const (
	testLease   = 7
	testGenesis = "0x1111111111111111111111111111111111111111111111111111111111111111"
	runningJSON = `{"commitment_status":"not verified","container_id":"c1","layout":2,"state":"RUNNING"}`
	stoppedJSON = `{"layout":2,"state":"STOPPED","stop_reason":"LEASE_COMPLETED"}`
	// The commitment of a verified deploy is the lease's resource hash (33 bytes).
	verifiedRunningJSON = `{"commitment_status":"verified","container_id":"c1","layout":2,"spec_commitment":"` +
		"3333333333333333333333333333333333333333333333333333333333333333" + `","state":"RUNNING"}`
)

var anchorHash = [32]byte{0xaa, 0xaa, 0xaa}

// chainOf signs an attested log for one lease: each step is (event type, payload).
func chainOf(signer eventlog.Signer, lease uint64, anchor [32]byte, steps ...[2]string) []eventlog.Entry {
	var out []eventlog.Entry
	prev := eventlog.ZeroHash
	for i, s := range steps {
		e := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte("provider:w1"),
			uint64(i+1), prev, s[0], []byte(s[1]), &eventlog.ChainAnchor{LeaseID: lease, BlockHash: anchor})
		out = append(out, e)
		prev = e.EventID
	}
	return out
}

func hex0x(b [32]byte) string { return "0x" + hex.EncodeToString(b[:]) }

// goodExport is the export a node would write for the log below.
func goodExport(provider [32]byte) blockchainbridge.TenantExport {
	return blockchainbridge.TenantExport{
		Format: blockchainbridge.TenantExportFormat, Host: "node.example", Genesis: testGenesis,
		Anchor: hex0x(anchorHash), AnchorNumber: "100", Lease: "7", Provider: hex0x(provider),
		Consumer: "0x" + strings.Repeat("22", 32), Bridge: "none", ResourceHash: "0x" + strings.Repeat("33", 32),
		State: "completed", End: "50", TerminalBlock: "50", ScheduledAt: "40",
		Scope: "consumer-signed", Answer: "holds",
		HeadNumber: "100", HeadHash: hex0x([32]byte{0xbb}), HeadState: "completed", HeadTerminalBlock: "50",
		EndReason: "tenant-stopped", EndBlock: "50", HeadEndReason: "tenant-stopped", HeadEndBlock: "50",
	}
}

const testSubject = "provider:w1"

func opts(provider [32]byte) Options {
	return Options{Provider: provider, Genesis: testGenesis, Subject: testSubject}
}

func TestTheStoppedLeaseIsShownWithItsReasonAndWhoAsked(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	got, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "STOPPED" || got.StopReason != "LEASE_COMPLETED" || got.WhoAsked != "consumer-signed" {
		t.Fatalf("want STOPPED, LEASE_COMPLETED, consumer-signed; got %+v", got)
	}
	if got.Verdict != VerdictVerified || len(got.Reasons) != 0 {
		t.Fatalf("a passing log is verified with no reasons: %+v", got)
	}
	if got.AsOf != "as of block 100" || len(got.Limits) == 0 {
		t.Fatalf("the result says as of when, and what it cannot establish: %q %v", got.AsOf, got.Limits)
	}
	if !strings.HasPrefix(got.StopReasonCheck, "passes") {
		t.Fatalf("LEASE_COMPLETED at the anchor must pass: %q", got.StopReasonCheck)
	}
	if got.TenantCalls.Source != TenantCallsSource {
		t.Fatalf("the tenant calls must be labelled read by the exporter: %q", got.TenantCalls.Source)
	}
	for _, s := range got.Signers {
		if s.Check != "provider" {
			t.Fatalf("every entry is signed by the provider: %+v", got.Signers)
		}
	}
}

func TestACutLogIsRefusedWhenTheLeaseIsOver(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON})
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("a log without its STOPPED entry must be refused when the lease completed by the head")
	}
	// The same log against a head where the lease is still active is a RUNNING
	// log that cannot be stopped yet: not verified, never a pass.
	export := goodExport(p.PublicKey())
	export.HeadState, export.State, export.Scope, export.Answer = "active", "active", "not-verified", "not-verified"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified {
		t.Fatalf("a running log is not verified: %+v", got)
	}
}

func TestAForeignKeyIsRefused(t *testing.T) {
	p, other := newSigner(t), newSigner(t)
	entries := chainOf(other, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("a signer that is not the provider must be refused")
	}
}

func TestAProviderWithKeyHistoryIsNotVerifiedNotFailed(t *testing.T) {
	p, old := newSigner(t), newSigner(t)
	entries := chainOf(old, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.ProviderKeyHistory = true
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatalf("key history means not verified, never a failure: %v", err)
	}
	if !strings.HasPrefix(got.Signers[0].Check, "not verified") || got.Verdict != VerdictNotVerified {
		t.Fatalf("signer check and verdict: %+v", got)
	}
}

func TestAStrangersKeyWithKeyHistoryNeverPasses(t *testing.T) {
	p, stranger := newSigner(t), newSigner(t)
	entries := chainOf(stranger, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.ProviderKeyHistory = true
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified {
		t.Fatalf("one unverified signer makes the whole result not verified: %+v", got)
	}
}

func TestAChangedPayloadIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	entries[1].Payload = []byte(strings.Replace(stoppedJSON, "LEASE_COMPLETED", "CONTROL_PLANE_REQUESTED", 1))
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("a changed payload must be refused")
	}
}

func TestAnotherLeaseIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, 8, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("an export for lease 7 must not read a log of lease 8")
	}
}

func TestAnExportForAnotherAnchorIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.Anchor = hex0x([32]byte{0xbb})
	if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
		t.Fatal("the export must be for the STOPPED entry's anchor")
	}
}

func TestTheExpectedGenesisIsCheckedAgainstTheUsersValue(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	o := opts(p.PublicKey())
	o.Genesis = "0x2222222222222222222222222222222222222222222222222222222222222222"
	if _, err := Observe(entries, goodExport(p.PublicKey()), o); err == nil {
		t.Fatal("a different genesis must be refused")
	}
}

func TestATerminalBlockAfterTheAnchorIsNotVerified(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.TerminalBlock = "150"
	export.HeadTerminalBlock = "150"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified || !strings.HasPrefix(got.StopReasonCheck, "not verified") {
		t.Fatalf("a terminal block above the anchor must not pass: %q", got.StopReasonCheck)
	}
}

func TestACommitmentThatIsNotTheLeasesResourceHashIsRefused(t *testing.T) {
	p := newSigner(t)
	other := `{"commitment_status":"verified","container_id":"c1","layout":2,"spec_commitment":"` + strings.Repeat("ab", 32) + `","state":"RUNNING"}`
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", other}, [2]string{"STOPPED", stoppedJSON})
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("a verified commitment other than the lease's resource hash must be refused")
	}
}

func TestAnotherSubjectIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	o := opts(p.PublicKey())
	o.Subject = "provider:w2"
	if _, err := Observe(entries, goodExport(p.PublicKey()), o); err == nil {
		t.Fatal("a log of another subject must be refused")
	}
}

func TestACustodialStopNeverPasses(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.Scope = "custodial"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.WhoAsked != "custodial" || got.Verdict != VerdictNotVerified {
		t.Fatalf("a custodial request is shown as custodial and never passes: %+v", got)
	}
}

// The start of the lease is checked by itself: the stop side is left passing
// or absent, and the scheduling call alone decides.
func TestALeaseTheTenantDidNotScheduleNeverPasses(t *testing.T) {
	p := newSigner(t)
	ended := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	running := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON})
	for _, c := range []struct{ scope, want string }{
		{"consumer-signed", "consumer-signed"},
		{"custodial", "custodial"},
		{"not-verified", "not verified"},
	} {
		export := goodExport(p.PublicKey())
		export.Scope = c.scope
		got, err := Observe(ended, export, opts(p.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		signed := c.want == "consumer-signed"
		if got.WhoScheduled != c.want || (got.Verdict == VerdictVerified) != signed {
			t.Fatalf("scope %s: who scheduled %q, verdict %q", c.scope, got.WhoScheduled, got.Verdict)
		}
		if strings.Contains(strings.Join(got.Reasons, "; "), "who scheduled") == signed {
			t.Fatalf("scope %s: the start must be its own reason exactly when it fails: %v", c.scope, got.Reasons)
		}

		// Still running: the start is shown before any stop exists.
		export.State, export.HeadState, export.Answer = "active", "active", "not-verified"
		export.TerminalBlock, export.HeadTerminalBlock = "", ""
		got, err = Observe(running, export, opts(p.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		if got.WhoScheduled != c.want {
			t.Fatalf("scope %s, running lease: who scheduled %q", c.scope, got.WhoScheduled)
		}
	}
}

func TestAnActiveLeaseWithAHoldsAnswerIsNotConsumerSigned(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.State = "active"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.WhoAsked == "consumer-signed" {
		t.Fatalf("an active lease is not a tenant's completion: %+v", got)
	}
}

func TestAnExpiredLeaseIsNotVerifiedNotCut(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON})
	export := goodExport(p.PublicKey())
	export.HeadState, export.State = "expired", "expired"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatalf("an expired lease is not verified, not refused: %v", err)
	}
	if got.Verdict != VerdictNotVerified {
		t.Fatalf("verdict: %+v", got)
	}
}

// ADR-039 Amendment 7, point 6: the chain decides, never the label.
func TestTheEndOfATermIsCheckedAgainstTheLeasesEnd(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON},
		[2]string{"STOPPED", `{"layout":2,"state":"STOPPED","stop_reason":"LEASE_ENDED"}`})
	for _, tc := range []struct {
		name, state, end string
		passes, verified bool
	}{
		{"active at its end", "active", "100", true, true},
		{"expired", "expired", "50", true, true},
		{"one block early", "active", "101", false, false},
		{"completed", "completed", "50", false, false},
		{"never started", "created", "50", false, false},
		{"disputed, so not final", "disputed", "50", true, false},
	} {
		export := goodExport(p.PublicKey())
		export.State, export.HeadState, export.End = tc.state, tc.state, tc.end
		export.Answer = "not-verified"
		if tc.state != "completed" {
			export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
		}
		got, err := Observe(entries, export, opts(p.PublicKey()))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if strings.HasPrefix(got.StopReasonCheck, "passes") != tc.passes || (got.Verdict == VerdictVerified) != tc.verified {
			t.Errorf("%s: check %q, verdict %s, reasons %v", tc.name, got.StopReasonCheck, got.Verdict, got.Reasons)
		}
		if tc.passes && (got.WhoAsked != TermEnded || !strings.Contains(got.StopReasonCheck, "does not prove")) {
			t.Errorf("%s: who asked %q, check %q", tc.name, got.WhoAsked, got.StopReasonCheck)
		}
	}
	// The other conditions still hold: a term the tenant did not schedule is not verified.
	export := goodExport(p.PublicKey())
	export.State, export.HeadState, export.End = "active", "active", "50"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	export.Scope, export.Answer = "custodial", "not-verified"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict == VerdictVerified {
		t.Fatalf("a custodial lease must not be verified: %+v", got)
	}
}

// ADR-028 Amendment 2: an Agent that did not see the end of a term writes no entry, and the reader blames nobody.
func TestATermThatEndedWithNoStopEntryIsNotKnown(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON})
	for _, tc := range []struct {
		name, state, end, terminal string
		notKnown, refused          bool
	}{
		{"active past its end", "active", "100", "none", true, false},
		{"expired", "expired", "50", "none", true, false},
		{"completed after its end", "completed", "50", "51", true, false},
		{"completed before its end", "completed", "50", "49", false, true},
		{"still running", "active", "101", "none", false, false},
		{"never started", "created", "50", "none", false, false},
	} {
		export := goodExport(p.PublicKey())
		export.State, export.HeadState, export.End, export.Answer = tc.state, tc.state, tc.end, "not-verified"
		export.TerminalBlock, export.HeadTerminalBlock = tc.terminal, tc.terminal
		got, err := Observe(entries, export, opts(p.PublicKey()))
		if (err != nil) != tc.refused {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.refused {
			continue
		}
		if (got.StopReasonCheck == TermEndNotKnown) != tc.notKnown || got.Verdict != VerdictNotVerified {
			t.Errorf("%s: check %q, verdict %s", tc.name, got.StopReasonCheck, got.Verdict)
		}
	}
}

// A file cut before its signed STOPPED entry can't be told from one that never had it, so the reading must say so.
func TestALogCutBeforeItsStopEntryReadsAsNotKnown(t *testing.T) {
	p := newSigner(t)
	whole := chainOf(p, testLease, anchorHash,
		[2]string{"RUNNING", verifiedRunningJSON},
		[2]string{"STOPPED", `{"layout":2,"state":"STOPPED","stop_reason":"LEASE_ENDED"}`})
	export := goodExport(p.PublicKey())
	export.State, export.HeadState, export.End, export.Answer = "expired", "expired", "50", "not-verified"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	got, err := Observe(whole, export, opts(p.PublicKey()))
	if err != nil || got.StopReason != "LEASE_ENDED" {
		t.Fatalf("the whole log must show its stop: %+v, %v", got, err)
	}
	got, err = Observe(whole[:1], export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.StopReasonCheck != TermEndNotKnown || got.Verdict != VerdictNotVerified {
		t.Fatalf("check %q, verdict %s", got.StopReasonCheck, got.Verdict)
	}
	for _, want := range []string{"last entries were removed reads the same", "rules none out"} {
		if !strings.Contains(got.StopReasonCheck, want) {
			t.Errorf("the reading must say %q: %s", want, got.StopReasonCheck)
		}
	}
}

func TestAnExportOfAnotherLastEntryIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON})
	export := goodExport(p.PublicKey())
	export.HeadState, export.State = "active", "active"
	export.Anchor = hex0x([32]byte{0xcc})
	if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
		t.Fatal("the export must be for the log's last entry's anchor")
	}
}

func TestTheVectorFileDecodesAndANonCanonicalPayloadIsRefused(t *testing.T) {
	data, err := os.ReadFile("../../../provider-agent/crates/agent-api/testdata/attestation-layout-2.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if _, err := DecodePayload([]byte(line)); err != nil {
			t.Fatalf("vector %q must decode: %v", line, err)
		}
	}
	for _, bad := range []string{
		`{"layout":2,"state":"STOPPED","stop_reason":"LEASE_COMPLETED", "x":1}`,
		`{ "layout":2,"state":"STOPPED","stop_reason":"LEASE_COMPLETED"}`,
		`{"layout":2,"state":"STOPPED","state":"STOPPED","stop_reason":"LEASE_COMPLETED"}`,
		`{"layout":2,"state":"STOPPED","stop_reason":"NOT_A_REASON"}`,
		`{"layout":2,"state":"RUNNING","commitment_status":"not verified","container_id":"c 1"}`,
	} {
		if _, err := DecodePayload([]byte(bad)); err == nil {
			t.Fatalf("non-canonical payload accepted: %s", bad)
		}
	}
}

func TestTheExportRefusesUnknownRepeatedAndTrailingData(t *testing.T) {
	good, _ := json.Marshal(goodExport([32]byte{1}))
	if _, err := ParseExport(good); err != nil {
		t.Fatalf("a good export parses: %v", err)
	}
	for name, data := range map[string]string{
		"unknown key":     strings.Replace(string(good), "{", `{"extra":1,`, 1),
		"repeated key":    strings.Replace(string(good), "{", `{"lease":"7",`, 1),
		"trailing data":   string(good) + " x",
		"another format":  strings.Replace(string(good), "openinfra-tenant-export/4", "openinfra-tenant-export/3", 1),
		"capitalised key": strings.Replace(string(good), `"lease"`, `"Lease"`, 1),
		"missing key":     strings.Replace(string(good), `"host":"node.example",`, "", 1),
		"null value":      strings.Replace(string(good), `"bridge":"none"`, `"bridge":null`, 1),
		"unknown state":   strings.Replace(string(good), `"state":"completed"`, `"state":"unknown"`, 1),
		"unknown end":     strings.Replace(string(good), `"end_reason":"tenant-stopped"`, `"end_reason":"provider-fault"`, 1),
		"no head end":     strings.Replace(string(good), `"head_end_reason":"tenant-stopped",`, "", 1),
		"unknown answer":  strings.Replace(string(good), `"answer":"holds"`, `"answer":"yes"`, 1),
	} {
		if _, err := ParseExport([]byte(data)); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

// chainWithAnchors signs steps whose anchors differ, as a late Stop RPC does.
type step struct {
	event, payload string
	anchor         [32]byte
}

func chainWithAnchors(signer eventlog.Signer, lease uint64, steps ...step) []eventlog.Entry {
	var out []eventlog.Entry
	prev := eventlog.ZeroHash
	for i, s := range steps {
		e := eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte(testSubject),
			uint64(i+1), prev, s.event, []byte(s.payload), &eventlog.ChainAnchor{LeaseID: lease, BlockHash: s.anchor})
		out = append(out, e)
		prev = e.EventID
	}
	return out
}

func TestProviderSignedEntriesWithKeyHistoryAreNotVerified(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.ProviderKeyHistory = true
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified {
		t.Fatalf("the retired key of a rotated provider must not verify: %+v", got)
	}
}

func TestALateStopWithAnotherAnchorIsChecked(t *testing.T) {
	p := newSigner(t)
	stopA := [32]byte{0xaa}
	stopB := [32]byte{0xbb}
	entries := chainWithAnchors(p, testLease,
		step{"RUNNING", verifiedRunningJSON, anchorHash},
		step{"STOPPED", stoppedJSON, stopA},
		step{"STOPPED", stoppedJSON, stopB})
	export := goodExport(p.PublicKey())
	export.Anchor = hex0x(stopA)
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatalf("an honest late stop must not be refused: %v", err)
	}
	if got.Verdict != VerdictVerified {
		t.Fatalf("the shown stop is the first: %+v", got)
	}
	export.Anchor = hex0x(stopB)
	if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
		t.Fatal("the export must be for the STOPPED entry shown")
	}
}

func TestALogWithoutARunningEntryIsNotVerified(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"STOPPED", stoppedJSON})
	got, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified || !strings.Contains(strings.Join(got.Reasons, ";"), "no RUNNING") {
		t.Fatalf("a deploy missing from the log is a reason: %+v", got)
	}
}

func TestAnUnverifiedRunningCommitmentIsNotVerified(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	got, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified {
		t.Fatalf("an unverified commitment is a reason: %+v", got)
	}
}

func TestAHeadBelowTheAnchorIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.HeadNumber = "99"
	if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
		t.Fatal("a head below the anchor must be refused")
	}
}

func TestATerminalLeaseWhoseHeadDiffersIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.HeadTerminalBlock = "60"
	if _, err := Observe(entries, export, opts(p.PublicKey())); err == nil {
		t.Fatal("a terminal lease whose terminal block differs at the head must be refused")
	}
}

func TestADisputedLeaseIsNotFinal(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	export := goodExport(p.PublicKey())
	export.State, export.HeadState = "disputed", "disputed"
	export.TerminalBlock, export.HeadTerminalBlock = "none", "none"
	got, err := Observe(entries, export, opts(p.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictNotVerified || !strings.Contains(strings.Join(got.Reasons, ";"), "disputed") {
		t.Fatalf("a disputed lease is not final: %+v", got)
	}
}

// snapshotOver signs a SNAPSHOT over the entry it follows, as the Agent does: it
// covers that entry and reuses its anchor.
func snapshotOver(signer eventlog.Signer, prev eventlog.Entry) eventlog.Entry {
	payload, _ := eventlog.EncodeProviderSnapshotPayload(eventlog.ProviderSnapshotPayload{
		CoveredSequence: prev.Sequence,
		CoveredEventID:  hex.EncodeToString(prev.EventID[:]),
		AnchorSequence:  prev.Sequence,
	})
	return eventlog.Sign(signer, eventlog.SubjectProviderAttested, []byte(testSubject),
		prev.Sequence+1, prev.EventID, snapshotEventType, payload, prev.ChainAnchor)
}

// SN10: a snapshot in the middle of a chain is checked and does not change the state.
func TestASnapshotInTheMiddleIsCheckedAndKeepsTheState(t *testing.T) {
	p := newSigner(t)
	running := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON})[0]
	snap := snapshotOver(p, running)
	stopped := eventlog.Sign(p, eventlog.SubjectProviderAttested, []byte(testSubject),
		3, snap.EventID, "STOPPED", []byte(stoppedJSON), &eventlog.ChainAnchor{LeaseID: testLease, BlockHash: anchorHash})
	entries := []eventlog.Entry{running, snap, stopped}
	got, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatalf("a chain with a valid snapshot in the middle must read: %v", err)
	}
	if got.State != "STOPPED" || got.StopReason != "LEASE_COMPLETED" || got.Verdict != VerdictVerified {
		t.Fatalf("the snapshot must not change the state: %+v", got)
	}
}

// SN10: a snapshot last is checked, and the state is the last state entry's.
func TestASnapshotLastIsCheckedAndTheStateIsTheLastStateEntrys(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON}, [2]string{"STOPPED", stoppedJSON})
	entries = append(entries, snapshotOver(p, entries[1]))
	got, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey()))
	if err != nil {
		t.Fatalf("a chain with a valid snapshot last must read: %v", err)
	}
	if got.State != "STOPPED" || got.StopReason != "LEASE_COMPLETED" || got.Verdict != VerdictVerified {
		t.Fatalf("the state must be the STOPPED entry's, not the snapshot's: %+v", got)
	}
	if got.LastSequence != 3 {
		t.Fatalf("last sequence = %d, want the snapshot's 3", got.LastSequence)
	}
}

// SN10: a snapshot that names the wrong entry is refused, not shown.
func TestASnapshotThatNamesTheWrongEntryIsRefused(t *testing.T) {
	p := newSigner(t)
	entries := chainOf(p, testLease, anchorHash, [2]string{"RUNNING", verifiedRunningJSON})
	payload, _ := eventlog.EncodeProviderSnapshotPayload(eventlog.ProviderSnapshotPayload{
		CoveredSequence: 1,
		CoveredEventID:  strings.Repeat("ab", 32),
		AnchorSequence:  1,
	})
	bad := eventlog.Sign(p, eventlog.SubjectProviderAttested, []byte(testSubject),
		2, entries[0].EventID, snapshotEventType, payload, entries[0].ChainAnchor)
	entries = append(entries, bad)
	if _, err := Observe(entries, goodExport(p.PublicKey()), opts(p.PublicKey())); err == nil {
		t.Fatal("a snapshot that does not name the entry it covers must be refused")
	}
}

// #800: each stop reason K9 cannot check says why, and a provider's own statement never passes.
func TestUnverifiedStopReasonsSayWhy(t *testing.T) {
	for _, reason := range []string{"PROVIDER_STATEMENT", "PROVIDER_FAULT", "ABANDONED", "GOVERNANCE", "TENANT_REQUESTED"} {
		got := unverifiedStopReason(reason)
		if !strings.HasPrefix(got, "not verified") {
			t.Fatalf("%s must be not verified, got %q", reason, got)
		}
	}
	for _, reason := range []string{"PROVIDER_STATEMENT", "PROVIDER_FAULT"} {
		if !strings.Contains(unverifiedStopReason(reason), "never proof of a fault") {
			t.Fatalf("%s must say a provider's statement is not proof, got %q", reason, unverifiedStopReason(reason))
		}
	}
}
