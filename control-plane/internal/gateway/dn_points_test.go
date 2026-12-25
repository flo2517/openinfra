package gateway

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
)

// DN31: every lookup a request makes, the CNAME round included, spends the account's budget.
func TestDN31EveryLookupOfARequestSpendsTheBudget(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	body := f.declaration(t, "shop.example.com", 7, 1)
	var last int
	for i := 0; i < maxLookupsPerAccountMinute+2; i++ {
		last = ownPost(t, in.Handler(), body)
	}
	if runs := int(f.cnameRuns.Load()); runs > maxLookupsPerAccountMinute {
		t.Fatalf("the CNAME round ran %d times in a minute, the budget is %d", runs, maxLookupsPerAccountMinute)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("a replay past the budget answered %d, want 429", last)
	}
}

// DN37: a sweep that looked up one declaration must not open a record that was replaced during the
// lookup: a withdrawal and a newer declaration of the same lease run in the middle.
func TestDN37SweepIgnoresADeclarationReplacedDuringItsLookup(t *testing.T) {
	f := newOwnFixture(t)
	first := f.intake(t, true)
	if code := ownPost(t, first.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	first.mu.Lock()
	oldH := first.decls[dkey("shop.example.com", 7)].H
	first.mu.Unlock()

	newKey, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	cfg := first.cfg
	var in *OwnIntake
	sweeping, inside := false, false
	cfg.RecordCheck = func(_ context.Context, _ string, wants [][32]byte) []ownname.Outcome {
		out := make([]ownname.Outcome, len(wants))
		for i := range out {
			out[i] = ownname.AgreedPresent
		}
		if sweeping && !inside {
			inside = true
			ownPost(t, in.Handler(), f.declarationExpiring(t, "shop.example.com", 7, 2, 1)) // withdrawal
			// A newer declaration with a rotated key: the record hash covers the key, not the revision.
			f.presentKey = [32]byte{}
			copy(f.presentKey[:], newKey.PublicKey()[:32])
			ownPost(t, in.Handler(), declarationWithKey(t, f, newKey, "shop.example.com", 7, 3, 5000))
			inside = false
		}
		return out
	}
	in, err = NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	sweeping = true
	in.sweepOne(context.Background(), dkey("shop.example.com", 7), 100)
	for _, d := range f.table.StateOf("shop.example.com").Decls {
		if d == oldH {
			t.Fatalf("the sweep reopened the replaced record %s", hex.EncodeToString([]byte(d))[:8])
		}
	}
}

// DN31 and DN37 use the same fixture as the rest of the intake tests.
var _ = hex.EncodeToString
