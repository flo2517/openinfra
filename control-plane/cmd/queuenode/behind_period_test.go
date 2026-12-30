package main

import (
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuenode"
)

// A period holds about period*behindMaxProbes/RepairPeerTimeout probes, so many chains stretch it.
func TestBehindPeriodStretchesWithTheChainCount(t *testing.T) {
	const every = 5 * time.Minute
	if got := behindPeriod(every, 10); got != every {
		t.Fatalf("10 chains: period %s, want the configured %s", got, every)
	}
	got := behindPeriod(every, 1000)
	want := 1000 * queuenode.RepairPeerTimeout / behindMaxProbes
	if got != want {
		t.Fatalf("1000 chains: period %s, want %s", got, want)
	}
}
