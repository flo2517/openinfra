package tenantclient

import (
	"testing"
	"time"
)

// The dates are a release's: 100-block rounds, 288-round days, 90 days kept.
func TestHistoryDepositFollowsThePruningRule(t *testing.T) {
	const roundLength, kept, perDay = 100, 90, 96
	const blocksPerDay = 288 * roundLength
	// A list from window 10, replaced in day 2, ended in day 5.
	spans := []span{
		{from: 10, leaves: 8, deposit: 3},
		{from: 2*perDay + 1, leaves: 9, deposit: 3},
		{from: 5 * perDay, leaves: 0, deposit: 3},
	}
	for _, c := range []struct {
		name        string
		day         uint64
		due, nextAt uint64
	}{
		{"just after the end", 6, 0, (3 + kept) * blocksPerDay},
		// The first entry ended inside day 2: it goes once day 3 is the oldest kept.
		{"the day before", 2 + kept, 0, (3 + kept) * blocksPerDay},
		{"the first is due", 3 + kept, 3, (5 + kept) * blocksPerDay},
		// An entry that ended at a day's first window is due that day.
		{"all are due", 5 + kept, 9, 0},
	} {
		block := c.day * blocksPerDay
		got := historyDeposit(spans, block, roundLength, kept)
		wantNext := time.Duration(0)
		if c.nextAt > 0 {
			wantNext = time.Duration(c.nextAt-block) * blockTime
		}
		if got.Held != 9 || got.Due != c.due || got.InForce != 0 || got.NextIn != wantNext {
			t.Errorf("%s: %+v, want due %d next %v", c.name, got, c.due, wantNext)
		}
	}
	// The entry of a list in force is held and has no date.
	got := historyDeposit(spans[:2], 100*blocksPerDay, roundLength, kept)
	if got.Held != 6 || got.Due != 3 || got.InForce != 3 || got.NextIn != 0 {
		t.Errorf("a list in force: %+v", got)
	}
}
