package gateway

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/ownname"
)

// A name restored after a restart is not served until a check in this run agrees on it.
func TestARestoredOwnNameIsServedOnlyAfterACheckInThisRun(t *testing.T) {
	f := newOwnFixture(t)
	path := filepath.Join(t.TempDir(), "own.json")
	cfg := f.intake(t, true).cfg
	cfg.StatePath = path
	first, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, first.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	if _, _, _, ok := first.OwnDeclaration("shop.example.com", 7); !ok {
		t.Fatal("a name checked in this run is not served")
	}
	restarted, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := restarted.OwnDeclaration("shop.example.com", 7); ok {
		t.Fatal("a restored name is served before any check in this run")
	}
	if ans := restarted.statusOf("shop.example.com", 7, true, 100); ans.State == "open" {
		t.Fatalf("status of a restored name is %q before a check", ans.State)
	}
	restarted.Sweep(context.Background())
	if _, _, _, ok := restarted.OwnDeclaration("shop.example.com", 7); !ok {
		t.Fatal("a restored name is not served after a check in this run agreed on it")
	}
}

// An open name whose lease the gateway does not route now is reported as waiting, not open.
func TestAnOpenNameThatIsNotRoutedIsNotReportedOpen(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	in.cfg.Served = func(uint64) bool { return true }
	if ans := in.statusOf("shop.example.com", 7, true, 100); ans.State != "open" {
		t.Fatalf("routed open name: state %q, want open", ans.State)
	}
	in.cfg.Served = func(uint64) bool { return false }
	if ans := in.statusOf("shop.example.com", 7, true, 100); ans.State != "waiting" {
		t.Fatalf("unrouted open name: state %q, want waiting", ans.State)
	}
}

// One account at its share of names is refused with 429, the limit named, not a service outage.
func TestAnAccountAtItsShareIsRefusedAsALimit(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	acc := [32]byte{0x77}
	acct := hex.EncodeToString(acc[:])
	in.mu.Lock()
	in.decls = map[string]ownDecl{}
	for i := 0; i < maxOwnDeclsPerAccount; i++ {
		name := fmt.Sprintf("n%d.example.com", i)
		in.decls[dkey(name, uint64(100+i))] = ownDecl{Name: name, Account: acct, Lease: uint64(100 + i)}
	}
	in.mu.Unlock()
	d := ownname.Declaration{FullName: "shop.example.com", Lease: 7}
	if code := in.boundsCheck(d, acc); code != http.StatusTooManyRequests {
		t.Fatalf("an account at its share: %d, want 429", code)
	}
}
