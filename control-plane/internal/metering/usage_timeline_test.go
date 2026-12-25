package metering

import (
	"testing"
	"time"
)

func TestPeriodsOfNeverShowsAZeroOrAnInventedFigure(t *testing.T) {
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	pointer := func(at time.Time) *time.Time { return &at }
	running := timelineWorkload{createdAt: start, updatedAt: at(1), state: "RUNNING", hasContainer: true}
	stopped := timelineWorkload{createdAt: start, updatedAt: at(70), state: "STOPPED", hasContainer: true}
	rows := []statementRow{
		{sequence: 1, at: at(5)}, // the Agent's baseline: nothing measured yet
		{sequence: 2, previous: pointer(at(5)), at: at(55), cpu: 7, ram: 9, invoiceLineID: "line"},
	}

	type span struct {
		from, to int
		status   string
	}
	check := func(name string, got []UsagePeriod, want ...span) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %d periods, want %d: %+v", name, len(got), len(want), got)
		}
		for i, period := range got {
			if !period.From.Equal(at(want[i].from)) || !period.To.Equal(at(want[i].to)) || period.Status != want[i].status {
				t.Fatalf("%s: period %d = %+v, want %+v", name, i, period, want[i])
			}
			if (period.Status == StatusMeasured) != (period.CPUCoreSeconds != nil) ||
				(period.Status == StatusUnavailable && (period.RAMMBSeconds != nil || period.InvoiceLineID != "")) {
				t.Fatalf("%s: period %d carries the wrong figures: %+v", name, i, period)
			}
		}
	}
	before := span{0, 5, StatusUnavailable}
	measured := span{5, 55, StatusMeasured}

	check("read lately", periodsOf(running, rows, nil, false, true, at(100)), before, measured)
	check("two readings missed", periodsOf(running, rows, nil, false, true, at(156)),
		before, measured, span{55, 156, StatusUnavailable})
	check("never read", periodsOf(running, nil, nil, false, true, at(101)), span{0, 101, StatusUnavailable})
	check("stopped, final statement awaited", periodsOf(stopped, rows, nil, false, true, at(100)), before, measured)
	check("stopped, no final statement came", periodsOf(stopped, rows, nil, false, true, at(131)),
		before, measured, span{55, 70, StatusUnavailable})
	// The final statement of a container that is gone adds nothing: the time since the last reading was not read.
	closing := append(rows[:2:2], statementRow{sequence: 3, previous: pointer(at(55)), at: at(72), final: true})
	check("final statement with nothing read", periodsOf(stopped, closing, nil, false, true, at(500)),
		before, measured, span{55, 70, StatusUnavailable})
	check("a page that is not the last", periodsOf(running, rows, nil, false, false, at(900)), before, measured)
	never := stopped
	never.hasContainer = false
	check("never ran", periodsOf(never, nil, nil, false, true, at(900)))
}
