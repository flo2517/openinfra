package main

import (
	"testing"
	"time"
)

// A grant with no life left is refused, so no success is printed for it.
func TestRefuseSpentGrantTTLRefusesAGrantOverAtOnce(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second} {
		if err := refuseSpentGrantTTL(ttl, 0); err == nil {
			t.Fatalf("ttl %s was accepted", ttl)
		}
	}
	if err := refuseSpentGrantTTL(time.Minute, time.Hour); err != nil {
		t.Fatalf("a grant with life left was refused: %v", err)
	}
}
