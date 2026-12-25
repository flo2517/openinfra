package orchestrator

import (
	"testing"
	"time"
)

func TestTakenLeaseAlertNeedsSeveralWithinTheWindow(t *testing.T) {
	var taken takenLeases
	start := time.Unix(1_000_000, 0)
	for i := range takenLeaseAlertAbove {
		if taken.note(start.Add(time.Duration(i) * time.Minute)) {
			t.Fatalf("alert after %d ids", i+1)
		}
	}
	if !taken.note(start.Add(takenLeaseWindow - time.Second)) {
		t.Fatal("no alert although more ids than the threshold were taken within the window")
	}
	// The window has passed: one more is not enough.
	if taken.note(start.Add(2*takenLeaseWindow + time.Hour)) {
		t.Fatal("alert although the earlier ids are older than the window")
	}
}
