package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
)

type ownFakeLeases struct {
	facts LeaseFacts
	found bool
	err   error
}

func (f ownFakeLeases) LeaseFacts(context.Context, uint64) (LeaseFacts, bool, error) {
	return f.facts, f.found, f.err
}

type ownFixture struct {
	priv       *compositesig.PrivateKey
	gateway    [32]byte
	genesis    [32]byte
	leases     *ownFakeLeases
	presentKey [32]byte
	cname      func(string) (bool, bool)
	cnameRuns  atomic.Int32
	recordOK   bool
	table      *ownname.Table
	live       map[uint64]bool
	leasePort  OwnLeasePort
	overHooks  []uint64
	pairOn     bool
	statePath  string
	headNum    atomic.Uint64 // the finalized head the fixture reports; 0 means 100
}

func newOwnFixture(t *testing.T) *ownFixture {
	t.Helper()
	priv, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f := &ownFixture{priv: priv, live: map[uint64]bool{7: true}}
	f.gateway = [32]byte{0x44}
	f.genesis = [32]byte{0x55}
	consumer := [32]byte{}
	copy(consumer[:], priv.PublicKey()[:32])
	f.leases = &ownFakeLeases{facts: LeaseFacts{Active: true, Consumer: consumer}, found: true}
	copy(f.presentKey[:], priv.PublicKey()[:32])
	f.cname = func(string) (bool, bool) { return false, true }
	f.recordOK = true
	f.leasePort = func(context.Context, uint64) (uint16, bool, error) { return 8443, true, nil }
	f.table = ownname.NewTable(100, 100, 100, "gateway.test", func(l uint64) bool { return f.live[l] }, func(string, uint64) {})
	return f
}

func (f *ownFixture) intake(t *testing.T, enabled bool) *OwnIntake {
	t.Helper()
	cfg := OwnIntakeConfig{
		Enabled:       enabled,
		PairEnabled:   f.pairOn,
		GroupConsumer: [32]byte{0x99},
		StatePath:     f.statePath,
		Gateway:       f.gateway,
		OwnGenesis:    f.genesis,
		Leases:        f.leases,
		Head: func(context.Context) (string, uint64, error) {
			if n := f.headNum.Load(); n != 0 {
				return "0xhead", n, nil
			}
			return "0xhead", 100, nil
		},
		CNAMECheck: func(_ context.Context, name string) (bool, bool) {
			f.cnameRuns.Add(1)
			return f.cname(name)
		},
		Table:      f.table,
		PresentKey: func(context.Context, [32]byte) ([32]byte, error) { return f.presentKey, nil },
	}
	cfg.LeasePort = f.leasePort
	cfg.LeaseOver = func(lease uint64) { f.overHooks = append(f.overHooks, lease) }
	if f.recordOK {
		cfg.RecordCheck = perHash(func([32]byte) ownname.Outcome { return ownname.AgreedPresent })
	}
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// declaration builds a signed version 2 declaration for the fixture's tenant.
func (f *ownFixture) declaration(t *testing.T, name string, lease, revision uint64) []byte {
	t.Helper()
	return f.declarationExpiring(t, name, lease, revision, 5000)
}

func (f *ownFixture) declarationExpiring(t *testing.T, name string, lease, revision, expiry uint64) []byte {
	t.Helper()
	return f.declarationSalted(t, name, lease, revision, expiry, 0x9)
}

// declarationSalted is a declaration with a salt of its own. Another salt is another record hash.
func (f *ownFixture) declarationSalted(t *testing.T, name string, lease, revision, expiry uint64, salt byte) []byte {
	t.Helper()
	d := ownname.Declaration{
		FullName: name,
		Lease:    lease,
		Port:     8443,
		Genesis:  f.genesis,
		Key:      f.priv.PublicKey(),
		Gateway:  f.gateway,
		Revision: revision,
		Expiry:   expiry,
	}
	for i := range d.Salt {
		d.Salt[i] = salt
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = f.priv.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func ownPost(t *testing.T, h http.Handler, body []byte) int {
	t.Helper()
	code, _ := ownPostAnswer(t, h, body)
	return code
}

// ownPostAnswer is the status and the text of the answer to one declaration.
func ownPostAnswer(t *testing.T, h http.Handler, body []byte) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v2/ingress", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestOwnIntakeIsOffByDefault(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, false)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNotFound {
		t.Fatalf("a disabled intake answered %d", code)
	}
	if f.table.Len() != 0 {
		t.Fatal("a disabled intake opened a name")
	}
}

func TestOwnIntakeRefusesWhatItCannotDecode(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), []byte("not a declaration")); code != http.StatusBadRequest {
		t.Fatalf("undecodable body answered %d", code)
	}
	bad := f.declaration(t, "shop.example.com", 7, 1)
	bad[len(bad)-1] ^= 1
	if code := ownPost(t, in.Handler(), bad); code != http.StatusUnauthorized {
		t.Fatalf("a bad signature answered %d", code)
	}
	if n := f.cnameRuns.Load(); n != 0 {
		t.Fatalf("%d lookups ran for a declaration that failed before them", n)
	}
}

func TestOwnIntakeLeaseCheckBeforeAnyLookup(t *testing.T) {
	f := newOwnFixture(t)
	f.leases.facts.Active = false
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusConflict {
		t.Fatalf("an inactive lease answered %d", code)
	}
	if n := f.cnameRuns.Load(); n != 0 {
		t.Fatalf("a lookup ran for a lease that is not active (%d)", n)
	}
}

func TestOwnIntakeRefusesACNAMEAtTheFullName(t *testing.T) {
	f := newOwnFixture(t)
	f.cname = func(string) (bool, bool) { return true, true }
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusConflict {
		t.Fatalf("a CNAME at the full name answered %d", code)
	}
	if f.table.Len() != 0 {
		t.Fatal("a CNAME at the full name opened the name")
	}
}

func TestOwnIntakeRetriesAnUnansweredLookup(t *testing.T) {
	f := newOwnFixture(t)
	f.cname = func(string) (bool, bool) { return false, false }
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("an unanswered lookup answered %d", code)
	}
	if f.table.Len() != 0 {
		t.Fatal("an unanswered lookup opened the name")
	}
}

func TestOwnIntakeOpensOnlyWhenTheRecordAgrees(t *testing.T) {
	f := newOwnFixture(t)
	f.recordOK = false
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusAccepted {
		t.Fatalf("an unchecked declaration answered %d", code)
	}
	if f.table.Len() != 0 {
		t.Fatal("a declaration with no record check opened a name")
	}
}

func TestOwnIntakeOpensAndServesWhileTheLeaseIsLive(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("an agreed declaration answered %d", code)
	}
	if l, err := f.table.Serve("shop.example.com"); err != nil || l != 7 {
		t.Fatalf("serve: lease %d, err %v", l, err)
	}
	f.live[7] = false
	if _, err := f.table.Serve("shop.example.com"); err == nil {
		t.Fatal("the name served while its lease was not live")
	}
}

func TestOwnIntakeRefusesAnOlderRevision(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 5)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 4)); code != http.StatusConflict {
		t.Fatalf("an older revision answered %d", code)
	}
}

func TestOwnIntakeFullTableRefusesWithoutTouchingOthers(t *testing.T) {
	f := newOwnFixture(t)
	f.table = ownname.NewTable(1, 100, 100, "gateway.test", func(l uint64) bool { return f.live[l] }, func(string, uint64) {})
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "a.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first name answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "b.example.com", 7, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("a full table answered %d", code)
	}
	if _, err := f.table.Serve("a.example.com"); err != nil {
		t.Fatal("the existing name stopped when the table refused a new one")
	}
}

func TestOwnIntakeRefusesANameServedAsALeaseRoute(t *testing.T) {
	f := newOwnFixture(t)
	if err := f.table.MarkLease("shop.gateway.test", 7); err != nil {
		t.Fatal(err)
	}
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.gateway.test", 7, 1)); code != http.StatusConflict {
		t.Fatalf("a name served as a lease route was taken by a name entry: %d", code)
	}
}

// DN30: the declaration's Ed25519 half must be the account's present key at the finalized head.
func TestOwnIntakeRequiresThePresentKey(t *testing.T) {
	f := newOwnFixture(t)
	f.presentKey = [32]byte{0x77}
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusConflict {
		t.Fatalf("a key other than the present key answered %d", code)
	}
}

// DN23: a new holder waits for the old entry. While the old record agrees, it is refused;
// once the old record is gone, the old entry closes and the new holder takes the name.
func TestOwnIntakeHandsOverOnlyWhenTheOldRecordIsGone(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first holder answered %d", code)
	}
	// A second tenant with its own key on the same chain.
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	consumer2 := [32]byte{}
	copy(consumer2[:], other.PublicKey()[:32])
	f.leases.facts = LeaseFacts{Active: true, Consumer: consumer2}
	copy(f.presentKey[:], other.PublicKey()[:32])
	f.priv = other
	holder := f.intake(t, true)
	if code := ownPost(t, holder.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusConflict {
		t.Fatalf("a new holder took a name whose old record still agrees: %d", code)
	}
	// The old record is gone and the new one agrees: the old entry closes, the new one opens.
	newDecl := ownname.Declaration{FullName: "shop.example.com", Key: other.PublicKey(), Lease: 7, Genesis: f.genesis, Gateway: f.gateway, Port: 8443, Revision: 2, Expiry: 5000}
	for i := range newDecl.Salt {
		newDecl.Salt[i] = 0x9
	}
	newH, err := newDecl.RecordHashOf(f.genesis)
	if err != nil {
		t.Fatal(err)
	}
	cfg := holder.cfg
	cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if h == newH {
			return ownname.AgreedPresent
		}
		return ownname.AgreedAbsent
	})
	handover, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, handover.Handler(), f.declaration(t, "shop.example.com", 7, 2)); code != http.StatusNoContent {
		t.Fatalf("a new holder after the old record went answered %d", code)
	}
	if tenant, _, _ := f.table.Holder("shop.example.com"); tenant != hex.EncodeToString(consumer2[:]) {
		t.Fatal("the name did not pass to the new holder")
	}
}

// A lease whose route is dropped closes its own-domain names in the same step, through
// the route builder's hook (the lease-end path).
func TestALeaseRouteDropClosesItsNames(t *testing.T) {
	f := newOwnFixture(t)
	var cut []string
	f.table = ownname.NewTable(100, 100, 100, "gateway.test", func(l uint64) bool { return f.live[l] }, func(n string, _ uint64) { cut = append(cut, n) })
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	_, b := builderFor(t, struct{ RouteSource }{}, struct{ EndpointProber }{})
	b.WithLeaseEnd(func(l uint64) { in.LeaseEnded(l) })
	b.LeaseOver(7)
	if f.table.Len() != 0 {
		t.Fatal("a dropped lease route left its name served")
	}
	if len(cut) != 1 || cut[0] != "shop.example.com" {
		t.Fatalf("the name's connections were not cut: %v", cut)
	}
}

// DN26: a plain DNS failure during a change of owner does not take the name from its holder.
func TestOwnIntakeAFailedCheckDoesNotTakeTheName(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first holder answered %d", code)
	}
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	consumer2 := [32]byte{}
	copy(consumer2[:], other.PublicKey()[:32])
	f.leases.facts = LeaseFacts{Active: true, Consumer: consumer2}
	copy(f.presentKey[:], other.PublicKey()[:32])
	f.priv = other
	newDecl := ownname.Declaration{FullName: "shop.example.com", Key: other.PublicKey(), Lease: 7, Genesis: f.genesis, Gateway: f.gateway, Port: 8443, Revision: 2, Expiry: 5000}
	for i := range newDecl.Salt {
		newDecl.Salt[i] = 0x9
	}
	newH, err := newDecl.RecordHashOf(f.genesis)
	if err != nil {
		t.Fatal(err)
	}
	cfg := in.cfg
	cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if h == newH {
			return ownname.AgreedPresent // the new record agrees; the old one cannot be checked
		}
		return ownname.Unknown
	})
	unknown, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, unknown.Handler(), f.declaration(t, "shop.example.com", 7, 2)); code != http.StatusConflict {
		t.Fatalf("a failed check let a new holder in: %d", code)
	}
	if tenant, _, ok := f.table.Holder("shop.example.com"); !ok || tenant == hex.EncodeToString(consumer2[:]) {
		t.Fatal("a failed check took the name from its holder")
	}
}

// DN29: a dropped route (a stalled head, an endpoint refused) keeps the lease's names.
func TestADroppedRouteKeepsItsNames(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	_, b := builderFor(t, struct{ RouteSource }{}, struct{ EndpointProber }{})
	b.WithLeaseEnd(func(l uint64) { in.LeaseEnded(l) })
	b.drop(7)
	if f.table.Len() != 1 {
		t.Fatal("a dropped route closed the lease's names; only the chain may end them")
	}
}

// DN28: a declaration longer than the lifetime bound is refused.
func TestOwnIntakeRefusesALongLifetime(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 7, 1, 100+MaxOwnDeclarationLifetime+1)); code != http.StatusConflict {
		t.Fatalf("an over-long declaration answered %d", code)
	}
}

// DN28: an expired declaration newer than the floor withdraws its name and is recorded.
func TestOwnIntakeAnExpiredNewerDeclarationWithdrawsTheName(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 7, 2, 100)); code != http.StatusAccepted {
		t.Fatalf("an expired newer declaration answered %d", code)
	}
	if f.table.Len() != 0 {
		t.Fatal("an expired newer declaration did not withdraw the name")
	}
}

// DN28: the same revision with other content is refused.
func TestOwnIntakeRefusesAnEqualRevisionWithOtherContent(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 3)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 7, 3, 4000)); code != http.StatusConflict {
		t.Fatalf("an equal revision with other content answered %d", code)
	}
}

// DN27: the revision floor survives a restart; an unreadable file is set aside and the start continues.
func TestOwnIntakeKeepsTheRevisionFloorAcrossARestart(t *testing.T) {
	f := newOwnFixture(t)
	path := filepath.Join(t.TempDir(), "rev.json")
	cfg := f.intake(t, true).cfg
	cfg.StatePath = path
	first, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, first.Handler(), f.declaration(t, "shop.example.com", 7, 5)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	restarted, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, restarted.Handler(), f.declaration(t, "shop.example.com", 7, 4)); code != http.StatusConflict {
		t.Fatalf("a revision below the floor was accepted after a restart: %d", code)
	}
}

func TestOwnIntakeSetsAnUnreadableFloorAsideAndStarts(t *testing.T) {
	f := newOwnFixture(t)
	path := filepath.Join(t.TempDir(), "rev.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := f.intake(t, true).cfg
	cfg.StatePath = path
	if _, err := NewOwnIntake(cfg); err != nil {
		t.Fatalf("an unreadable floor stopped the intake: %v", err)
	}
	if _, err := os.Stat(path + ".unreadable"); err != nil {
		t.Fatal("the unreadable floor was not set aside")
	}
}

// DN31: a full revision floor refuses a new pair and keeps the others.
func TestOwnIntakeRefusesANewPairWhenTheFloorIsFull(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	in.mu.Lock()
	for i := 0; i < maxOwnRevisions; i++ {
		in.revisions[revKey(1000+uint64(i), "x.example.com")] = ownRev{Revision: 1}
	}
	in.mu.Unlock()
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("a full floor answered %d for a new pair", code)
	}
}

// perHash adapts a per-hash judge to the record check: every hash is judged on the same call.
func perHash(f func(h [32]byte) ownname.Outcome) OwnRecordCheck {
	return func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
		out := make([]ownname.Outcome, len(wants))
		for i, w := range wants {
			out[i] = f(w)
		}
		return out
	}
}

// DN32: a withdrawal for a name with no proof writes nothing.
func TestOwnIntakeAWithdrawalWithNoProofWritesNothing(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationExpiring(t, "ghost.example.com", 7, 9, 100)); code != http.StatusAccepted {
		t.Fatalf("an expired declaration with no proof answered %d", code)
	}
	in.mu.Lock()
	n := len(in.revisions)
	in.mu.Unlock()
	if n != 0 {
		t.Fatalf("a withdrawal with no proof wrote %d floor entries", n)
	}
}

// DN33: a withdrawal by one lease removes only that lease from a name the leases share.
func TestOwnIntakeAWithdrawalRemovesOnlyItsOwnLease(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 8, 1)); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d", code)
	}
	f.live[8] = true
	if code := ownPost(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 8, 2, 100)); code != http.StatusAccepted {
		t.Fatalf("lease 8's withdrawal answered %d", code)
	}
	if l, err := f.table.Serve("shop.example.com"); err != nil || l != 7 {
		t.Fatalf("lease 8's withdrawal closed the name for lease 7: lease %d, err %v", l, err)
	}
}

// DN32: a lease's pairs are cleared when it ends.
func TestOwnIntakeLeaseEndClearsItsPairs(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	in.LeaseEnded(7)
	in.mu.Lock()
	n := len(in.revisions)
	in.mu.Unlock()
	if n != 0 {
		t.Fatalf("the floor kept %d pairs of an ended lease", n)
	}
}

// DN27: a recorded name whose record is later absent closes only after the one-hour grace,
// and a restart checks it again before it is served.
func TestOwnSweepClosesAfterTheGraceAndAfterARestart(t *testing.T) {
	f := newOwnFixture(t)
	clock := time.Unix(1_000_000, 0)
	path := filepath.Join(t.TempDir(), "state.json")
	cfg := f.intake(t, true).cfg
	cfg.StatePath = path
	cfg.Now = func() time.Time { return clock }
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	present := false
	cfg.RecordCheck = func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
		out := make([]ownname.Outcome, len(wants))
		for i := range wants {
			if present {
				out[i] = ownname.AgreedPresent
			} else {
				out[i] = ownname.AgreedAbsent
			}
		}
		return out
	}
	in.cfg.RecordCheck = cfg.RecordCheck
	in.cfg.Head = cfg.Head
	in.Sweep(context.Background())
	if f.table.Len() != 1 {
		t.Fatal("an absent record closed the name at once, before the grace")
	}
	clock = clock.Add(61 * time.Minute)
	in.Sweep(context.Background())
	if f.table.Len() != 0 {
		t.Fatal("the name stayed open after an hour of agreed absence")
	}
	// Restart: the record is present again. The name is served only after a sweep checks it.
	present = true
	restarted, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.table.Len() != 0 {
		t.Fatal("a restart served a name before its record was checked")
	}
	restarted.Sweep(context.Background())
	if f.table.Len() != 1 {
		t.Fatal("a sweep after the restart did not open the name on its present record")
	}
}

// DN26: the old holder and the new record are judged in one lookup.
func TestOwnIntakeJudgesTheOldHolderInOneLookup(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first holder answered %d", code)
	}
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	consumer2 := [32]byte{}
	copy(consumer2[:], other.PublicKey()[:32])
	f.leases.facts = LeaseFacts{Active: true, Consumer: consumer2}
	copy(f.presentKey[:], other.PublicKey()[:32])
	f.priv = other
	newDecl := ownname.Declaration{FullName: "shop.example.com", Key: other.PublicKey(), Lease: 7, Genesis: f.genesis, Gateway: f.gateway, Port: 8443, Revision: 2, Expiry: 5000}
	for i := range newDecl.Salt {
		newDecl.Salt[i] = 0x9
	}
	newH, err := newDecl.RecordHashOf(f.genesis)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	cfg := in.cfg
	cfg.RecordCheck = func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
		calls++
		out := make([]ownname.Outcome, len(wants))
		for i, w := range wants {
			if w == newH {
				out[i] = ownname.AgreedPresent
			} else {
				out[i] = ownname.AgreedAbsent
			}
		}
		return out
	}
	handover, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, handover.Handler(), f.declaration(t, "shop.example.com", 7, 2)); code != http.StatusNoContent {
		t.Fatalf("hand-over answered %d", code)
	}
	if calls != 1 {
		t.Fatalf("the hand-over made %d lookups, want one", calls)
	}
}

// DN35: requests at the same time cannot pass the per-lease bound.
func TestOwnIntakeConcurrentRequestsKeepThePairBound(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	var wg sync.WaitGroup
	for i := 0; i < 3*maxOwnPairsPerLease; i++ {
		name := "n" + strconv.Itoa(i) + ".example.com"
		body := f.declaration(t, name, 7, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ownPost(t, in.Handler(), body)
		}()
	}
	wg.Wait()
	in.mu.Lock()
	n := 0
	for _, r := range in.revisions {
		if r.Lease == 7 {
			n++
		}
	}
	in.mu.Unlock()
	if n > maxOwnPairsPerLease {
		t.Fatalf("%d pairs for one lease, the bound is %d", n, maxOwnPairsPerLease)
	}
}

// DN31: the per-account bound refuses a new pair for an account at its bound.
func TestOwnIntakePerAccountBound(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	acc := hex.EncodeToString(f.priv.PublicKey()[:32])
	in.mu.Lock()
	for i := 0; i < maxOwnPairsPerAccount; i++ {
		in.revisions[revKey(uint64(1000+i), "x.example.com")] = ownRev{Revision: 1, Lease: uint64(1000 + i), Account: acc}
	}
	in.mu.Unlock()
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("an account at its pair bound answered %d", code)
	}
}

// DN34: a state file that cannot be read turns saves off, so a later save cannot overwrite it.
func TestOwnIntakeAReadErrorTurnsSavesOff(t *testing.T) {
	f := newOwnFixture(t)
	dir := t.TempDir()
	cfg := f.intake(t, true).cfg
	cfg.StatePath = dir // a directory: reading it fails, and it is not a malformed file
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !in.saveOff {
		t.Fatal("a state file that could not be read left saves on")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("the unreadable state was touched")
	}
}

// The declared port must equal the container port of the lease's signed record (ADR-069 §8).
func TestOwnIntakePortMustMatchTheLeaseRecord(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	f.leasePort = func(context.Context, uint64) (uint16, bool, error) { return 9000, true, nil }
	in.cfg.LeasePort = f.leasePort
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusUnprocessableEntity {
		t.Fatalf("a different port answered %d", code)
	}
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("a refused port opened the name")
	}
}

func TestOwnIntakeVersionOneRecordRefusesTheName(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	in.cfg.LeasePort = func(context.Context, uint64) (uint16, bool, error) { return 0, true, nil }
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusUnprocessableEntity {
		t.Fatalf("a record without a container port answered %d", code)
	}
}

func TestOwnIntakeWaitsWhileTheLeaseRecordIsMissing(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	in.cfg.LeasePort = func(context.Context, uint64) (uint16, bool, error) { return 0, false, nil }
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusAccepted {
		t.Fatalf("a missing record answered %d", code)
	}
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("a missing record opened the name")
	}
}

// DN29: the sweep ends a lease only on a clear answer from the finalized chain.
func TestOwnIntakeSweepEndsALeaseOnlyOnAClearAnswer(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("setup answered %d", code)
	}
	f.leases.err = errors.New("chain unreadable")
	f.leases.facts.Over = true
	in.Sweep(context.Background())
	if len(f.overHooks) != 0 {
		t.Fatal("an unreadable chain ended the lease")
	}
	f.leases.err = nil
	f.leases.facts.Over = false
	in.Sweep(context.Background())
	if len(f.overHooks) != 0 {
		t.Fatal("a lease that is not over was ended")
	}
	f.leases.facts.Over = true
	in.Sweep(context.Background())
	if len(f.overHooks) != 1 || f.overHooks[0] != 7 {
		t.Fatalf("a clear answer did not call LeaseOver: %v", f.overHooks)
	}
}

// DN38: after a restart the names that were routed are open again, so the first to post cannot
// take one that its loaded entry still holds.
func TestOwnIntakeRestartRestoresRoutedNames(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	in.cfg.StatePath = t.TempDir() + "/own.json"
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("setup answered %d", code)
	}
	cfg := in.cfg
	cfg.Table = ownname.NewTable(100, 100, 100, "gateway.test", func(uint64) bool { return true }, func(string, uint64) {})
	again, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := again.cfg.Table.Holder("shop.example.com"); !ok {
		t.Fatal("a routed name was not open after the restart")
	}
}

// DN40: a changed present key keeps a name served for KeyChangeGrace, then ends it.
func TestOwnIntakeKeyChangeKeepsTheNameForTheGrace(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("setup answered %d", code)
	}
	var other [32]byte
	other[0] = 0x77
	f.presentKey = other
	in.Sweep(context.Background())
	if _, _, ok := f.table.Holder("shop.example.com"); !ok {
		t.Fatal("the name closed at once on a key change")
	}
	later := time.Now().Add(KeyChangeGrace + time.Hour)
	in.cfg.Now = func() time.Time { return later }
	in.Sweep(context.Background())
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("the name stayed open past the grace")
	}
}

// DN31: one account cannot start more lookups in a minute than its budget.
func TestOwnIntakeLookupBudgetPerAccount(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	codes := []int{}
	for i := 0; i < maxLookupsPerAccountMinute+1; i++ {
		codes = append(codes, in.takeLookup("acct"))
		if codes[i] == 0 {
			in.releaseLookup()
		}
	}
	if codes[maxLookupsPerAccountMinute] != http.StatusTooManyRequests {
		t.Fatalf("lookup past the budget answered %v", codes)
	}
}

// DN36: two leases of one account can serve one name. Each lease's entry ends on its own: the
// name stays served while one entry is open, and closes when the last one ends.
func TestOwnIntakeTwoLeasesOnOneNameEndSeparately(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 8, 1)); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d", code)
	}
	in.LeaseEnded(8)
	if _, _, ok := f.table.Holder("shop.example.com"); !ok {
		t.Fatal("the name closed when only one of its two leases ended")
	}
	in.LeaseEnded(7)
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("the name stayed open after its last lease ended")
	}
}

// declarationAt is declaration with its own port and salt: a second record of one account.
func (f *ownFixture) declarationAt(t *testing.T, name string, lease, revision uint64, port uint16, salt byte) []byte {
	t.Helper()
	d := ownname.Declaration{
		FullName: name, Lease: lease, Port: port, Genesis: f.genesis,
		Key: f.priv.PublicKey(), Gateway: f.gateway, Revision: revision, Expiry: 5000,
	}
	for i := range d.Salt {
		d.Salt[i] = salt
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = f.priv.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// DN41: two records of one account serve one name, each with its own port and salt. When one
// record's string is removed, only its own entry closes; the other keeps serving.
func TestOwnIntakeTwoRecordsOfOneAccountEachEndAlone(t *testing.T) {
	f := newOwnFixture(t)
	f.leasePort = func(_ context.Context, lease uint64) (uint16, bool, error) {
		if lease == 8 {
			return 9443, true, nil
		}
		return 8443, true, nil
	}
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 7, 1, 8443, 0x9)); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 8, 1, 9443, 0x5)); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d", code)
	}
	if st := f.table.StateOf("shop.example.com"); len(st.Decls) != 2 {
		t.Fatalf("the name holds %d records, want 2", len(st.Decls))
	}
	in.mu.Lock()
	h8 := in.decls[dkey("shop.example.com", 8)].H
	in.mu.Unlock()
	in.cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if hex.EncodeToString(h[:]) == h8 {
			return ownname.AgreedAbsent // lease 8's string is gone
		}
		return ownname.AgreedPresent
	})
	// A routed string that went absent keeps its name for one hour from the first absent answer
	// (DN13): the first sweep sees the absence, the next one, two hours on, closes the record.
	base := time.Now()
	in.cfg.Now = func() time.Time { return base.Add(2 * time.Hour) }
	in.Sweep(context.Background())
	in.cfg.Now = func() time.Time { return base.Add(4 * time.Hour) }
	in.Sweep(context.Background())
	st := f.table.StateOf("shop.example.com")
	if !st.Held || len(st.Decls) != 1 {
		t.Fatalf("after one string went, the name holds %+v, want the other record only", st)
	}
	if _, _, ok := f.table.Holder("shop.example.com"); !ok {
		t.Fatal("the other record's name closed with the first")
	}
}

// A move to another account replaces every record the old account holds at once: the new
// account's proof must agree, and every old record must be absent.
func TestOwnIntakeMoveReplacesEveryOldRecord(t *testing.T) {
	f := newOwnFixture(t)
	f.leasePort = func(_ context.Context, lease uint64) (uint16, bool, error) {
		if lease == 8 {
			return 9443, true, nil
		}
		return 8443, true, nil
	}
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 7, 1, 8443, 0x9)); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 8, 1, 9443, 0x5)); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d", code)
	}
	if st := f.table.StateOf("shop.example.com"); len(st.Decls) != 2 {
		t.Fatalf("the old account holds %d records, want 2", len(st.Decls))
	}

	// The new account: its own key, now its present key, and its lease.
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x61 + i)
	}
	newKey, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	var newAcct [32]byte
	copy(newAcct[:], newKey.PublicKey()[:32])
	f.leases.facts.Consumer = newAcct
	copy(f.presentKey[:], newKey.PublicKey()[:32])

	d := ownname.Declaration{
		FullName: "shop.example.com", Lease: 7, Port: 8443, Genesis: f.genesis,
		Key: newKey.PublicKey(), Gateway: f.gateway, Revision: 1, Expiry: 5000,
	}
	for i := range d.Salt {
		d.Salt[i] = 0x3
	}
	newH, err := d.RecordHashOf(f.genesis)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = newKey.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}

	cfg := in.cfg
	cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if h == newH {
			return ownname.AgreedPresent
		}
		return ownname.AgreedAbsent // both old strings are gone
	})
	mover, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v2/ingress", bytes.NewReader(sealed))
	rec := httptest.NewRecorder()
	mover.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the move answered %d, want 204", rec.Code)
	}
	st := f.table.StateOf("shop.example.com")
	if len(st.Decls) != 1 || st.Decls[0] != hex.EncodeToString(newH[:]) {
		t.Fatalf("after the move the name holds %v, want only the new record", st.Decls)
	}
	if st.Tenant != hex.EncodeToString(newAcct[:]) {
		t.Fatal("the name did not pass to the new account")
	}
}

// declarationWithKey signs a declaration for the given composite key, as its holder would.
func declarationWithKey(t *testing.T, f *ownFixture, key *compositesig.PrivateKey, name string, lease, revision, expiry uint64) []byte {
	t.Helper()
	d := ownname.Declaration{
		FullName: name, Lease: lease, Port: 8443, Genesis: f.genesis, Key: key.PublicKey(),
		Gateway: f.gateway, Revision: revision, Expiry: expiry,
	}
	for i := range d.Salt {
		d.Salt[i] = 0x9
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = key.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// DN46: during the key-change grace the record check goes on, so an absent string still closes
// the name before the grace is over.
func TestOwnIntakeKeyChangeKeepsTheRecordCheck(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("setup answered %d", code)
	}
	var other [32]byte
	other[0] = 0x77
	f.presentKey = other
	in.cfg.RecordCheck = perHash(func([32]byte) ownname.Outcome { return ownname.AgreedAbsent })
	base := time.Now()
	in.cfg.Now = func() time.Time { return base.Add(2 * time.Hour) }
	in.Sweep(context.Background())
	if _, _, ok := f.table.Holder("shop.example.com"); !ok {
		t.Fatal("the name closed at the first sight of the key change")
	}
	in.cfg.Now = func() time.Time { return base.Add(4 * time.Hour) }
	in.Sweep(context.Background())
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("an absent string was kept during the key-change grace")
	}
}

// DN47: a lease withdraws its name with the new key, though the name was declared with the old one.
func TestOwnIntakeWithdrawWithTheNewKey(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("setup answered %d", code)
	}
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x41 + i)
	}
	newKey, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	copy(f.presentKey[:], newKey.PublicKey()[:32])
	withdrawal := declarationWithKey(t, f, newKey, "shop.example.com", 7, 2, 50) // expired at head 100
	if code := ownPost(t, in.Handler(), withdrawal); code != http.StatusAccepted {
		t.Fatalf("the withdrawal with the new key answered %d, want 202", code)
	}
	if _, _, ok := f.table.Holder("shop.example.com"); ok {
		t.Fatal("the name stayed open after its withdrawal with the new key")
	}
}

// DN44, DN45: after a move, the saved state holds no entry of the old account, and a restart
// opens the name for the new account only.
func TestOwnIntakeMoveSurvivesARestart(t *testing.T) {
	f := newOwnFixture(t)
	f.leasePort = func(_ context.Context, lease uint64) (uint16, bool, error) {
		if lease == 8 {
			return 9443, true, nil
		}
		return 8443, true, nil
	}
	in := f.intake(t, true)
	in.cfg.StatePath = t.TempDir() + "/own.json"
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 7, 1, 8443, 0x9)); code != http.StatusNoContent {
		t.Fatalf("lease 7 answered %d", code)
	}
	if code := ownPost(t, in.Handler(), f.declarationAt(t, "shop.example.com", 8, 1, 9443, 0x5)); code != http.StatusNoContent {
		t.Fatalf("lease 8 answered %d", code)
	}
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(0x61 + i)
	}
	newKey, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	var newAcct [32]byte
	copy(newAcct[:], newKey.PublicKey()[:32])
	f.leases.facts.Consumer = newAcct
	copy(f.presentKey[:], newKey.PublicKey()[:32])
	newDecl := declarationWithKey(t, f, newKey, "shop.example.com", 7, 2, 5000) // revision 2: lease 7 already holds revision 1 (the floor is per lease and name)
	d, err := ownname.Decode(newDecl)
	if err != nil {
		t.Fatal(err)
	}
	newH, err := d.RecordHashOf(f.genesis)
	if err != nil {
		t.Fatal(err)
	}
	cfg := in.cfg
	cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if h == newH {
			return ownname.AgreedPresent
		}
		return ownname.AgreedAbsent
	})
	mover, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v2/ingress", bytes.NewReader(newDecl))
	rec := httptest.NewRecorder()
	mover.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("the move answered %d", rec.Code)
	}

	// A restart reads the saved state back into a fresh table.
	restart := cfg
	restart.Table = ownname.NewTable(100, 100, 100, "gateway.test", func(uint64) bool { return true }, func(string, uint64) {})
	again, err := NewOwnIntake(restart)
	if err != nil {
		t.Fatal(err)
	}
	tenant, _, ok := again.cfg.Table.Holder("shop.example.com")
	if !ok || tenant != hex.EncodeToString(newAcct[:]) {
		t.Fatalf("after the restart the name is held by %q, want the new account", tenant)
	}
	again.mu.Lock()
	for _, dd := range again.decls {
		if dd.Account != hex.EncodeToString(newAcct[:]) {
			again.mu.Unlock()
			t.Fatal("the saved state keeps an entry of the old account after a move")
		}
	}
	again.mu.Unlock()
	if st := again.cfg.Table.StateOf("shop.example.com"); len(st.Decls) != 1 {
		t.Fatalf("after the restart the name holds %v, want only the new record", st.Decls)
	}
}

// A withdrawal whose revision is below the name's floor is refused, and says so: the name stays open.
func TestOwnIntakeAWithdrawalBelowTheFloorIsRefusedAndTheNameStaysOpen(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	in.mu.Lock()
	in.revisions[revKey(7, "shop.example.com")] = ownRev{Revision: 5, Digest: "other", Lease: 7, Record: "other", Port: 8443}
	in.mu.Unlock()
	code, text := ownPostAnswer(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 7, 2, 100))
	if code != http.StatusConflict || !strings.Contains(text, "later revision") {
		t.Fatalf("a refused withdrawal answered %d %q, want 409 that says to run again", code, text)
	}
	if f.table.Len() == 0 {
		t.Fatal("a refused withdrawal closed the name")
	}
}

// After a restart the table is empty until the names are checked again. A withdrawal with another record
// hash (another salt, as from another machine) still closes the name for its own account, and is recorded.
func TestOwnIntakeAWithdrawalAfterARestartWithAnotherRecordHashCloses(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationSalted(t, "shop.example.com", 7, 1, 5000, 0x9)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	f.table.RemoveLease("shop.example.com", 7) // the restart: the table is empty until the names are checked
	code, text := ownPostAnswer(t, in.Handler(), f.declarationSalted(t, "shop.example.com", 7, 2, 100, 0x0))
	if code != http.StatusAccepted || !strings.Contains(text, "withdrawn") {
		t.Fatalf("the withdrawal answered %d %q, want 202 withdrawn", code, text)
	}
	in.mu.Lock()
	floor := in.revisions[revKey(7, "shop.example.com")].Revision
	kept := len(in.decls)
	in.mu.Unlock()
	if floor != 2 || kept != 0 {
		t.Fatalf("the withdrawal was not recorded: floor %d, declarations kept %d", floor, kept)
	}
}

// A withdrawal of a name this account does not hold answers that nothing was held.
func TestOwnIntakeAWithdrawalWithNothingHeldSaysSo(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	code, text := ownPostAnswer(t, in.Handler(), f.declarationExpiring(t, "ghost.example.com", 7, 9, 100))
	if code != http.StatusAccepted || !strings.Contains(text, "nothing held") {
		t.Fatalf("a withdrawal with nothing held answered %d %q", code, text)
	}
}
