package gateway

import (
	"net/http"
	"testing"
	"time"
)

// DN31: the declarations kept per name and per lease are bounded.
func TestDN31DeclarationsPerNameAndPerLeaseAreBounded(t *testing.T) {
	f := newOwnFixture(t)
	clock := time.Unix(1_800_000_000, 0)
	cfg := f.intake(t, true).cfg
	cfg.Now = func() time.Time { return clock }
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// One request a minute keeps the per-account lookup budget out of the way.
	post := func(body []byte) int {
		clock = clock.Add(time.Minute)
		return ownPost(t, in.Handler(), body)
	}
	for lease := uint64(1); lease <= maxOwnDeclsPerName; lease++ {
		if code := post(f.declaration(t, "shop.example.com", lease, 1)); code != http.StatusNoContent {
			t.Fatalf("lease %d of the name answered %d", lease, code)
		}
	}
	if code := post(f.declaration(t, "shop.example.com", maxOwnDeclsPerName+1, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("one lease too many for a name answered %d, want 503", code)
	}
	// Per lease: one lease cannot hold more names than the table allows.
	for i := 0; i < 5; i++ {
		name := "lease" + string(rune('a'+i)) + ".example.com"
		if code := post(f.declaration(t, name, 9, 1)); code != http.StatusNoContent {
			t.Fatalf("name %d of lease 9 answered %d", i, code)
		}
	}
	if code := post(f.declaration(t, "sixth.example.com", 9, 1)); code != http.StatusServiceUnavailable {
		t.Fatalf("one name too many for a lease answered %d, want 503", code)
	}
}
