package gateway

import (
	"net/http"
	"testing"
	"time"
)

// A renewal (a newer revision of the same declaration: same key, salt and lease) keeps its
// record hash, which is the ID the route is decided by. The route must not be cut by a renewal.
func TestARenewalKeepsTheRouteByItsRecordHash(t *testing.T) {
	f := newOwnFixture(t)
	clock := time.Unix(1_800_000_000, 0)
	cfg := f.intake(t, true).cfg
	cfg.Now = func() time.Time { return clock }
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte) int {
		clock = clock.Add(time.Minute) // one request a minute keeps the lookup budget out of the way
		return ownPost(t, in.Handler(), body)
	}
	if code := post(f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first declaration answered %d", code)
	}
	in.mu.Lock()
	before := in.decls[dkey("shop.example.com", 7)]
	in.mu.Unlock()

	if code := post(f.declaration(t, "shop.example.com", 7, 2)); code != http.StatusNoContent {
		t.Fatalf("renewal answered %d", code)
	}
	in.mu.Lock()
	after := in.decls[dkey("shop.example.com", 7)]
	in.mu.Unlock()
	if after.H != before.H {
		t.Fatalf("a renewal changed the record hash the route is decided by: %s -> %s", before.H, after.H)
	}
	if after.State.Routed != after.H {
		t.Fatalf("after a renewal the name is routed by its record hash %s, got routed %q", after.H, after.State.Routed)
	}
	if l, err := f.table.Serve("shop.example.com"); err != nil || l != 7 {
		t.Fatalf("the name must stay served through lease 7 after a renewal: lease %d, err %v", l, err)
	}
}
