package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/gateway"
	"github.com/openinfra/network/internal/ownname"
	"golang.org/x/net/dns/dnsmessage"
)

var errBoom = errors.New("resolver unreachable")

// caaAnswer is one CAA answer as the resolver sends it: flags, tag length, tag, value.
func caaAnswer(r caaRecord) dnsmessage.Resource {
	data := append([]byte{0, byte(len(r.Tag))}, []byte(r.Tag+r.Value)...)
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: typeCAA}, Body: &dnsmessage.UnknownResource{Type: typeCAA, Data: data}}
}

func TestNextRevisionIsTheLargerOfNowAndLastPlusOne(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	if got := nextRevision(0, now); got != 1_800_000_000 {
		t.Fatalf("fresh revision = %d, want the current time", got)
	}
	if got := nextRevision(1_800_000_000, now); got != 1_800_000_001 {
		t.Fatalf("same-second revision = %d, want last+1", got)
	}
	if got := nextRevision(1_900_000_000, now); got != 1_900_000_001 {
		t.Fatalf("future stored revision = %d, want last+1", got)
	}
}

func TestOwnStateRoundTripIsMode0600AndAtomic(t *testing.T) {
	dir := t.TempDir()
	path := ownStatePath(dir, "aa", "bb")
	st, err := loadOwnState(path, "aa", "bb")
	if err != nil {
		t.Fatal(err)
	}
	st.Names["example.org"] = &ownName{Salt: strings.Repeat("01", 32), Leases: map[string]*ownEntry{
		"7": {Lease: 7, Port: 8080, Revision: 5, H: strings.Repeat("ab", 32)},
	}}
	if err := saveOwnState(path, st); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o, want 0600", info.Mode().Perm())
	}
	back, err := loadOwnState(path, "aa", "bb")
	if err != nil {
		t.Fatal(err)
	}
	if back.Names["example.org"].Leases["7"].Revision != 5 {
		t.Fatalf("revision lost in the round trip")
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".own-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestLoadOwnStateRefusesAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwnState(path, "aa", "bb"); err == nil {
		t.Fatal("an unreadable state file must be an error, not an empty state")
	}
}

func TestTXTStringIsTheExactAdrFormat(t *testing.T) {
	var h [32]byte
	h[0] = 0xab
	s := txtOf(h)
	if !strings.HasPrefix(s, "v=oi4 h=ab") || len(s) != len("v=oi4 h=")+64 {
		t.Fatalf("TXT string = %q", s)
	}
	if strings.ToLower(s) != s {
		t.Fatalf("TXT string must be lowercase hex: %q", s)
	}
}

func caa(tag, value string) caaRecord { return caaRecord{Tag: tag, Value: value} }

const testCA = "ca.example"
const testAcct = "https://ca.example/acct/1"

// DN56: every issue and issuewild record must be nobody or strict; one strict issue record is needed.
func TestCAARuleRefusesEveryRecordThatLetsAnotherAuthorityIssue(t *testing.T) {
	good := caa("issue", testCA+"; accounturi="+testAcct+"; validationmethods=dns-01")
	wildNobody := caa("issuewild", ";")
	if bad, err := checkOwnCAA([]caaRecord{good, wildNobody, caa("iodef", "mailto:x@example.org")}, testCA, testAcct); err != nil || len(bad) != 0 {
		t.Fatalf("a strict issue record, issuewild nobody and iodef pass: %v %v", bad, err)
	}
	refused := map[string][]caaRecord{
		"no records":            nil,
		"only issuewild strict": {caa("issuewild", testCA+"; accounturi="+testAcct+"; validationmethods=dns-01")},
		"a second authority":    {good, caa("issue", "other.example; accounturi=https://other.example/acct/9; validationmethods=dns-01")},
		"http-01 with dns-01":   {caa("issue", testCA+"; accounturi="+testAcct+"; validationmethods=http-01,dns-01")},
		"wildcard for another":  {good, caa("issuewild", "other.example; accounturi=https://other.example/acct/9; validationmethods=dns-01")},
		"account given twice":   {caa("issue", testCA+"; accounturi="+testAcct+"; accounturi="+testAcct+"; validationmethods=dns-01")},
		"only nobody for issue": {caa("issue", ";")},
		"other account":         {caa("issue", testCA+"; accounturi=https://ca.example/acct/2; validationmethods=dns-01")},
		"method given twice":    {caa("issue", testCA+"; accounturi="+testAcct+"; validationmethods=dns-01; validationmethods=dns-01")},
	}
	for name, set := range refused {
		if _, err := checkOwnCAA(set, testCA, testAcct); err == nil {
			t.Fatalf("%s: the rule must refuse", name)
		}
	}
	bad, err := checkOwnCAA([]caaRecord{good, caa("issue", "other.example; accounturi=https://other.example/acct/9; validationmethods=dns-01")}, testCA, testAcct)
	if err == nil || len(bad) != 1 || bad[0].Value != "other.example; accounturi=https://other.example/acct/9; validationmethods=dns-01" {
		t.Fatalf("the record to remove must be named: %v %v", bad, err)
	}
	if _, err := checkOwnCAA([]caaRecord{good}, "", testAcct); err == nil {
		t.Fatal("no --ca-domain: the rule must refuse, there is no placeholder")
	}
}

func TestCAAClimbsToTheFirstSetAndFailsClosedOnAnError(t *testing.T) {
	const acct = "https://ca.example/acct/1"
	want := caa("issue", "ca.example; accounturi="+acct+"; validationmethods=dns-01")
	asked := []string{}
	query := func(_ context.Context, _ string, name string, qtype dnsmessage.Type) ([]dnsmessage.Resource, error) {
		if qtype != typeCAA {
			t.Fatalf("the climb asks for CAA, got type %d", qtype)
		}
		asked = append(asked, name)
		if name == "example.org" {
			return []dnsmessage.Resource{caaAnswer(want)}, nil
		}
		return nil, nil
	}
	set, err := effectiveCAA(context.Background(), "x:53", "a.b.example.org", query)
	if err != nil || len(set) != 1 {
		t.Fatalf("climb: set %v err %v", set, err)
	}
	if strings.Join(asked, ",") != "a.b.example.org,b.example.org,example.org" {
		t.Fatalf("climb order = %v", asked)
	}
	failing := func(context.Context, string, string, dnsmessage.Type) ([]dnsmessage.Resource, error) {
		return nil, errBoom
	}
	if _, err := effectiveCAA(context.Background(), "x:53", "a.example.org", failing); err == nil {
		t.Fatal("a failed lookup must be an error, not an empty set")
	}
}

// fakeOwnChain is the finalized view the tool reads: one lease per account, one present key.
type fakeOwnChain struct {
	number  uint64
	account [32]byte
	present [32]byte
	leases  map[uint64]bool
	readErr error // when set, every chain read fails with it
}

func (c *fakeOwnChain) ReadHead(context.Context) (string, error) { return "0xhead", nil }
func (c *fakeOwnChain) HeaderNumberAt(context.Context, string) (uint64, error) {
	return c.number, nil
}
func (c *fakeOwnChain) FinalizedLeaseFactsAt(_ context.Context, _ string, lease uint64) (blockchainbridge.LeaseFacts, bool, error) {
	if c.readErr != nil {
		return blockchainbridge.LeaseFacts{}, false, c.readErr
	}
	if !c.leases[lease] {
		return blockchainbridge.LeaseFacts{}, false, nil
	}
	return blockchainbridge.LeaseFacts{Active: true, Consumer: c.account, End: 1_000_000}, true, nil
}
func (c *fakeOwnChain) PresentKeyAt(context.Context, string, [32]byte) ([32]byte, error) {
	return c.present, nil
}

// leaseReader serves the same finalized view to the intake.
type leaseReader struct{ c *fakeOwnChain }

func (l leaseReader) LeaseFacts(_ context.Context, lease uint64) (gateway.LeaseFacts, bool, error) {
	if !l.c.leases[lease] {
		return gateway.LeaseFacts{}, false, nil
	}
	return gateway.LeaseFacts{Active: true, Consumer: l.c.account}, true, nil
}

// ownTestRig runs the real own-domain intake behind httptest and points the tool at it.
type ownTestRig struct {
	chain    *fakeOwnChain
	intake   *httptest.Server
	requests atomic.Int64
	gateway  [32]byte
	genesis  [32]byte
	stateDir string
	wallet   *compositesig.PrivateKey
	rotated  *compositesig.PrivateKey
	// noRecordAgreement makes the gateway answer 202 for declarations: the string is not seen yet.
	noRecordAgreement bool
}

func newOwnTestRig(t *testing.T) *ownTestRig {
	t.Helper()
	return newOwnTestRigWith(t, false)
}

// newOwnTestRigWith builds the rig; pairs turns on the pair route, where a name opens only by a pair.
func newOwnTestRigWith(t *testing.T, pairs bool) *ownTestRig {
	t.Helper()
	ps := compositesig.Composite65
	key1, err := compositesig.GenerateKey(ps)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := compositesig.GenerateKey(ps)
	if err != nil {
		t.Fatal(err)
	}
	r := &ownTestRig{wallet: key1, rotated: key2, stateDir: t.TempDir()}
	r.gateway[0], r.genesis[0] = 0x77, 0x11
	r.chain = &fakeOwnChain{number: 100, leases: map[uint64]bool{7: true, 8: true}}
	copy(r.chain.account[:], key1.PublicKey()[:32])
	copy(r.chain.present[:], key1.PublicKey()[:32])
	var live = func(uint64) bool { return true }
	table := ownname.NewTable(100, 100, 100, "gateway.test", live, func(string, uint64) {})
	in, err := gateway.NewOwnIntake(gateway.OwnIntakeConfig{
		Enabled:     true,
		PairEnabled: pairs,
		// The group's account is another one: a pair for a lease of this group is refused.
		GroupConsumer: [32]byte{0x99},
		Gateway:       r.gateway,
		OwnGenesis:    r.genesis,
		Leases:        leaseReader{r.chain},
		Head:          func(context.Context) (string, uint64, error) { return "0xhead", r.chain.number, nil },
		PresentKey:    func(context.Context, [32]byte) ([32]byte, error) { return r.chain.present, nil },
		CNAMECheck:    func(context.Context, string) (bool, bool) { return false, true },
		// The record check agrees: a declaration is then 204, done. Without it the gateway says 202.
		RecordCheck: func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
			out := make([]ownname.Outcome, len(wants))
			for i := range out {
				out[i] = ownname.AgreedPresent
				if r.noRecordAgreement {
					out[i] = ownname.Unknown
				}
			}
			return out
		},
		// The lease's signed record declares the port the tool sends (8080). Without a port source
		// the gateway says 202 for everything.
		LeasePort: func(context.Context, uint64) (uint16, bool, error) { return 8080, true, nil },
		Table:     table,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := in.Handler()
	r.intake = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(r.intake.Close)

	oldChain, oldSigner, oldCAA := ownChainOpen, ownSigner, ownCAAFor
	t.Cleanup(func() { ownChainOpen, ownSigner, ownCAAFor = oldChain, oldSigner, oldCAA })
	ownChainOpen = func(string, bool) (ownChain, error) { return r.chain, nil }
	// Each call loads its own copy, as the wallet file does, because the tool wipes its key.
	ownSigner = func(path string) (*compositesig.PrivateKey, error) {
		k := r.wallet
		if path == "rotated" {
			k = r.rotated
		}
		return compositesig.NewPrivateKey(compositesig.Composite65, k.Seed())
	}
	ownCAAFor = func(context.Context, string, string) ([]caaRecord, error) {
		return []caaRecord{caa("issue", "ca.example; accounturi=https://ca.example/acct/1; validationmethods=dns-01")}, nil
	}
	return r
}

// args builds the flags the tool needs for the rig.
func (r *ownTestRig) args(wallet string, extra ...string) []string {
	base := []string{
		"--wallet", wallet,
		"--genesis", hex.EncodeToString(r.genesis[:]),
		"--gateway", hex.EncodeToString(r.gateway[:]),
		"--chain", "http://127.0.0.1:9944",
		"--intake", r.intake.URL,
		"--state-dir", r.stateDir,
		"--dns", "127.0.0.1:53",
		"--ca-account-uri", "https://ca.example/acct/1",
		"--ca-domain", "ca.example",
		"--expiry", "1100",
	}
	return append(base, extra...)
}

func (r *ownTestRig) state(t *testing.T) *ownState {
	t.Helper()
	acct := hex.EncodeToString(r.chain.account[:])
	st, err := loadOwnState(ownStatePath(r.stateDir, hex.EncodeToString(r.genesis[:]), acct), hex.EncodeToString(r.genesis[:]), acct)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TestDeclareResignWithdrawRoundTripsThroughTheRealIntake sends what the tool signs to the intake
// of the gateway, through declare, a key rotation, resign and withdraw. The account stays the same
// and its present key changes (ADR-049 Amendment 6).
func TestDeclareResignWithdrawRoundTripsThroughTheRealIntake(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer

	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
		t.Fatalf("declare: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "gateway answered 204") {
		t.Fatalf("declare was not accepted:\n%s", out.String())
	}
	first := r.state(t).Names["tenant.example.org"].Leases["7"]
	if first == nil || first.Revision == 0 {
		t.Fatal("declare did not store the accepted declaration")
	}

	// Rotate the account's present key. The old wallet must be refused before anything is sent.
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	before := r.requests.Load()
	out.Reset()
	err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out)
	if err == nil || !strings.Contains(err.Error(), "not the account's present key") {
		t.Fatalf("declare with the retired key must be refused locally, got %v", err)
	}
	if r.requests.Load() != before {
		t.Fatal("a refused declaration reached the intake")
	}

	// The retired key is refused by the intake too, when someone sends it directly.
	sealed, _, err := ownDeclaration(r.wallet, "tenant.example.org", [32]byte{}, 7, 8080, r.gateway, r.genesis, 1, 1100)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, err := postOwnDeclaration(r.intake.URL, sealed); err != nil || code == http.StatusNoContent || code == http.StatusAccepted {
		t.Fatalf("the intake must refuse the retired key, got %d %v", code, err)
	}

	// Resign with the present key: a new revision for the same name, lease and salt.
	out.Reset()
	if err := runOwnResign(r.args("rotated", "--lease", "7"), &out); err != nil {
		t.Fatalf("resign: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "gateway answered 204") {
		t.Fatalf("resign was not accepted:\n%s", out.String())
	}
	resigned := r.state(t).Names["tenant.example.org"].Leases["7"]
	if resigned.Revision <= first.Revision || resigned.Key != hex.EncodeToString(r.rotated.PublicKey()[:32]) {
		t.Fatalf("resign must raise the revision and sign with the present key: %+v", resigned)
	}

	// Withdraw the name through its lease from the present key: the entry goes.
	out.Reset()
	if err := runOwnWithdraw(r.args("rotated", "--name", "tenant.example.org", "--lease", "7"), &out); err != nil {
		t.Fatalf("withdraw: %v\n%s", err, out.String())
	}
	if _, ok := r.state(t).Names["tenant.example.org"]; ok {
		t.Fatal("withdraw must remove the name from the state")
	}
}

// The string to remove is the one that was published, also after a key change, and only once no other lease of
// the name uses it.
func TestWithdrawPrintsThePublishedStringOnce(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	for _, lease := range []string{"7", "8"} {
		if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", lease, "--port", "8080"), &out); err != nil {
			t.Fatalf("declare lease %s: %v\n%s", lease, err, out.String())
		}
	}
	published := ownTXTPrefix + r.state(t).Names["tenant.example.org"].Leases["7"].H
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	out.Reset()
	if err := runOwnWithdraw(r.args("rotated", "--name", "tenant.example.org", "--lease", "7"), &out); err != nil {
		t.Fatalf("withdraw lease 7: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "remove") {
		t.Fatalf("lease 8 still uses the string:\n%s", out.String())
	}
	out.Reset()
	if err := runOwnWithdraw(r.args("rotated", "--name", "tenant.example.org", "--lease", "8"), &out); err != nil {
		t.Fatalf("withdraw lease 8: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "remove this string from the zone: "+published) {
		t.Fatalf("the published string %s is not named:\n%s", published, out.String())
	}
}

// Only an answer that closed the name, or found nothing, lets the entry go; a refusal that a later revision
// cannot help does not ask for a rerun.
func TestWithdrawKeepsTheEntryUnlessTheGatewayClosedTheName(t *testing.T) {
	for _, c := range []struct {
		status      int
		reply       string
		gone, rerun bool
	}{
		{http.StatusAccepted, "withdrawn\n", true, false},
		{http.StatusAccepted, "nothing held\n", true, false},
		{http.StatusAccepted, "", false, false},
		{http.StatusNoContent, "", false, false},
		{http.StatusConflict, "the revision is below the name's floor: run again with a later revision\n", false, true},
		{http.StatusConflict, "", false, false},
		{http.StatusServiceUnavailable, "", false, false},
	} {
		r := newOwnTestRig(t)
		var out bytes.Buffer
		if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out); err != nil {
			t.Fatalf("declare: %v\n%s", err, out.String())
		}
		r.intake.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.reply))
		})
		out.Reset()
		err := runOwnWithdraw(r.args("wallet", "--name", "tenant.example.org", "--lease", "7"), &out)
		_, held := r.state(t).Names["tenant.example.org"]
		if (err == nil) != c.gone || held == c.gone || strings.Contains(out.String(), "run the withdrawal again") != c.rerun {
			t.Errorf("%d %q: err %v, entry held %v\n%s", c.status, c.reply, err, held, out.String())
		}
	}
}

// TestWithdrawWholeNameWorksFromAnotherComputer withdraws every lease of a name with only the
// account and the name, as a customer on another computer would.
func TestWithdrawWholeNameWorksFromAnotherComputer(t *testing.T) {
	r := newOwnTestRig(t)
	var out bytes.Buffer
	for _, lease := range []string{"7", "8"} {
		if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", lease, "--port", "8080"), &out); err != nil {
			t.Fatalf("declare lease %s: %v\n%s", lease, err, out.String())
		}
	}
	// Another computer has no state for this name: it must say so, and send nothing.
	acct := hex.EncodeToString(r.chain.account[:])
	copy(r.chain.present[:], r.rotated.PublicKey()[:32])
	before := r.requests.Load()
	other := t.TempDir()
	out.Reset()
	err := runOwnWithdraw(r.args("rotated", "--name", "tenant.example.org", "--account", acct, "--state-dir", other), &out)
	if err == nil || r.requests.Load() != before {
		t.Fatalf("without state the withdrawal must stop and send nothing: %v", err)
	}
	// On the computer that holds the state, the whole name goes.
	out.Reset()
	if err := runOwnWithdraw(r.args("rotated", "--name", "tenant.example.org", "--account", acct), &out); err != nil {
		t.Fatalf("withdraw whole name: %v\n%s", err, out.String())
	}
	if strings.Count(out.String(), "gateway answered 202") != 2 {
		t.Fatalf("one withdrawal per lease expected:\n%s", out.String())
	}
	if _, ok := r.state(t).Names["tenant.example.org"]; ok {
		t.Fatal("the name must leave the state")
	}
}

// TestDeclareRefusesWithoutCAARule keeps the default: no CAA restriction, no declaration sent.
func TestDeclareRefusesWithoutCAARule(t *testing.T) {
	r := newOwnTestRig(t)
	ownCAAFor = func(context.Context, string, string) ([]caaRecord, error) { return nil, nil }
	var out bytes.Buffer
	err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080"), &out)
	if err == nil || r.requests.Load() != 0 {
		t.Fatalf("without the CAA rule the declaration must not be sent: %v", err)
	}
	if !strings.Contains(out.String(), "CAA 0 issue") {
		t.Fatalf("the advice must show the record to add:\n%s", out.String())
	}
	out.Reset()
	if err := runOwnDeclare(r.args("wallet", "--name", "tenant.example.org", "--lease", "7", "--port", "8080", "--allow-unrestricted-caa"), &out); err != nil {
		t.Fatalf("with the explicit flag the tool goes on: %v\n%s", err, out.String())
	}
}
