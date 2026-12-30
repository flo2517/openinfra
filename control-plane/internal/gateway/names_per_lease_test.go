package gateway

import (
	"net/http"
	"testing"
	"time"
)

// A lease holds several names. A newer revision of one name must not close another name of the
// same lease, and a name that was given up keeps its revision floor, so a replay is refused.
func TestASecondNameOnTheLeaseDoesNotCloseTheFirst(t *testing.T) {
	f := newOwnFixture(t)
	clock := time.Unix(1_800_000_000, 0)
	cfg := f.intake(t, true).cfg
	cfg.Now = func() time.Time { return clock }
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte) int {
		clock = clock.Add(time.Minute)
		return ownPost(t, in.Handler(), body)
	}
	if code := post(f.declaration(t, "first.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("first name answered %d", code)
	}
	if code := post(f.declaration(t, "second.example.com", 7, 50)); code != http.StatusNoContent {
		t.Fatalf("second name answered %d", code)
	}
	if l, err := f.table.Serve("first.example.com"); err != nil || l != 7 {
		t.Fatalf("the second name's newer revision closed the first name: lease %d, err %v", l, err)
	}
}

func TestAGivenUpNameKeepsItsRevisionFloor(t *testing.T) {
	f := newOwnFixture(t)
	clock := time.Unix(1_800_000_000, 0)
	cfg := f.intake(t, true).cfg
	cfg.Now = func() time.Time { return clock }
	in, err := NewOwnIntake(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte) int {
		clock = clock.Add(time.Minute)
		return ownPost(t, in.Handler(), body)
	}
	if code := post(f.declaration(t, "shop.example.com", 7, 3)); code != http.StatusNoContent {
		t.Fatalf("declaration answered %d", code)
	}
	// Withdrawal: a newer revision that has already expired.
	if code := post(f.declarationExpiring(t, "shop.example.com", 7, 4, 1)); code != http.StatusNoContent && code != http.StatusAccepted {
		t.Fatalf("withdrawal answered %d", code)
	}
	// A replay of the old revision must not bring the name back.
	if code := post(f.declaration(t, "shop.example.com", 7, 3)); code == http.StatusNoContent {
		t.Fatal("a replayed revision of a given-up name was accepted")
	}
	if _, err := f.table.Serve("shop.example.com"); err == nil {
		t.Fatal("the given-up name must not be served")
	}
}
