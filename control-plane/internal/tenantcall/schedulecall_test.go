package tenantcall

import (
	"os"
	"testing"
)

// The committed schedule fixture: the version the reader gives must be the
// one the fixture was generated with. Read it from the fixture's own bytes.
func TestTheCommittedScheduleFixtureGivesItsVersion(t *testing.T) {
	b, err := os.ReadFile("../../../provider-agent/crates/agent-chain/testdata/runtime-fixtures/call_schedule_workload.bin")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ScheduleVersion(38, b)
	if err != nil {
		t.Fatal(err)
	}
	// golden_fixtures.rs builds this call with pallet_scheduling::SPEC_VERSION_V2.
	if v != 2 {
		t.Fatalf("spec_version %d, the generator used 2", v)
	}
	// The same bytes without the GPU count are the layout before spec 38.
	gpu := 2 + 32 + 1 + 20
	before := append(append([]byte{}, b[:gpu]...), b[gpu+1:]...)
	if v, err := ScheduleVersion(37, before); err != nil || v != 2 {
		t.Fatalf("before spec 38: version %d, %v", v, err)
	}
}
