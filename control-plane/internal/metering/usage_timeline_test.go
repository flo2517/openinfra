package metering

import (
	"fmt"
	"testing"
	"time"
)

func TestPeriodsOfNeverShowsAZeroOrAnInventedFigure(t *testing.T) {
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	pointer := func(at time.Time) *time.Time { return &at }
	running := []Run{{From: at(0)}}
	stopped := []Run{{From: at(0), To: at(70)}}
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
			if period.Status == StatusUnavailable && (period.CPUCoreSeconds != nil || period.RAMMBSeconds != nil ||
				period.NetworkEgressMB != nil || period.InvoiceLineID != "") {
				t.Fatalf("%s: period %d carries figures: %+v", name, i, period)
			}
		}
	}
	before := span{0, 5, StatusUnavailable}
	measured := span{5, 55, StatusMeasured}

	check("read lately", periodsOf(running, rows, nil, true, false, at(100)), before, measured)
	check("two readings missed", periodsOf(running, rows, nil, true, false, at(156)),
		before, measured, span{55, 156, StatusUnavailable})
	check("never read", periodsOf(running, nil, nil, true, false, at(101)), span{0, 101, StatusUnavailable})
	check("stopped, final statement awaited", periodsOf(stopped, rows, nil, true, false, at(100)), before, measured)
	check("stopped, final statement still asked for", periodsOf(stopped, rows, nil, true, true, at(500)), before, measured)
	check("stopped, no final statement came", periodsOf(stopped, rows, nil, true, false, at(131)),
		before, measured, span{55, 70, StatusUnavailable})
	// The final statement of a container that is gone adds nothing: the time since the last reading was not read.
	closing := append(rows[:2:2], statementRow{sequence: 3, previous: pointer(at(55)), at: at(72)})
	check("final statement with nothing read", periodsOf(stopped, closing, nil, true, false, at(500)),
		before, measured, span{55, 70, StatusUnavailable})
	check("a page that is not the last", periodsOf(running, rows, nil, false, false, at(900)), before, measured)
	check("never ran", periodsOf(nil, nil, nil, true, false, at(900)))

	// An Agent with a late clock: the statement is dated before the one it follows.
	late := append(rows[:2:2], statementRow{sequence: 3, previous: pointer(at(55)), at: at(52), cpu: 1, invoiceLineID: "line"})
	check("dated before the previous one", periodsOf(running, late, nil, false, false, at(100)),
		before, measured, span{55, 55, StatusMeasured})

	// Read after it was marked failed: the measured span keeps its end.
	check("read after the failure", periodsOf([]Run{{From: at(0), To: at(20)}}, rows, nil, true, false, at(900)), before, measured)
	// Waiting before it ran, and the time between two runs, are not usage that was not read.
	twice := []Run{{From: at(30), To: at(70)}, {From: at(200)}}
	check("two runs", periodsOf(twice, []statementRow{{sequence: 1, at: at(40)}}, nil, true, false, at(400)),
		span{30, 40, StatusUnavailable}, span{40, 70, StatusUnavailable}, span{200, 400, StatusUnavailable})
}

func TestAMeasuredPeriodShowsOnlyWhatWasRead(t *testing.T) {
	shown := func(row statementRow) string {
		period := periodOf(row, time.Time{})
		out := period.Status
		for _, counter := range []struct {
			name  string
			value *uint64
		}{
			{"cpu", period.CPUCoreSeconds}, {"ram", period.RAMMBSeconds}, {"storage", period.StorageGBSeconds},
			{"egress", period.NetworkEgressMB}, {"ingress", period.NetworkIngressMB},
		} {
			if counter.value != nil {
				out += fmt.Sprintf(" %s=%d", counter.name, *counter.value)
			}
		}
		return out
	}
	for name, tc := range map[string]struct {
		row  statementRow
		want string
	}{
		"storage and ingress are not measured": {statementRow{cpu: 3, ram: 4}, "measured cpu=3 ram=4 egress=0"},
		"an idle workload":                     {statementRow{ram: 4}, "measured cpu=0 ram=4 egress=0"},
		"Docker gave no memory breakdown":      {statementRow{cpu: 3}, "measured cpu=3"},
		"only the network was read":            {statementRow{egress: 2}, "measured egress=2"},
		"a priced span is never unavailable":   {statementRow{egress: 2, invoiceLineID: "line"}, "measured egress=2"},
		"storage, once an Agent measures it":   {statementRow{cpu: 1, ram: 1, storage: 5, ingress: 6}, "measured cpu=1 ram=1 storage=5 egress=0 ingress=6"},
		"nothing":                              {statementRow{}, "metering_unavailable"},
	} {
		if got := shown(tc.row); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
