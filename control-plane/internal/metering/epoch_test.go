package metering

import (
	"errors"
	"testing"
	"time"
)

func testSchedule(t *testing.T) PriceSchedule {
	t.Helper()
	schedule, ok := LookupPriceSchedule(1)
	if !ok {
		t.Fatal("price schedule 1 missing")
	}
	return schedule
}

// An unset epoch charges nothing, even for large usage: merging counters never bills.
func TestUnsetEpochChargesNothing(t *testing.T) {
	var e Epoch
	charge, err := ChargeForPeriod(e, time.Unix(1_000, 0), testSchedule(t), 1_000_000, 1_000_000, 1_000_000, 1_000_000, 1_000_000)
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	if charge != (Charge{}) {
		t.Fatalf("unset epoch charged %+v", charge)
	}
}

// A set epoch prices periods from its start onward and nothing before it.
func TestSetEpochPricesOnlyFromItsStart(t *testing.T) {
	now := time.Unix(1_000, 0)
	start := now.Add(time.Hour)
	e, err := NewEpoch(start, now)
	if err != nil {
		t.Fatalf("NewEpoch: %v", err)
	}
	schedule := testSchedule(t)

	before, err := ChargeForPeriod(e, start.Add(-time.Second), schedule, 10, 0, 0, 0, 0)
	if err != nil || before != (Charge{}) {
		t.Fatalf("period before the epoch: charge %+v, err %v; want zero", before, err)
	}
	at, err := ChargeForPeriod(e, start, schedule, 10, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("period at the epoch: %v", err)
	}
	want, _ := ComputeCharge(schedule, 10, 0, 0, 0, 0)
	if at != want {
		t.Fatalf("period at the epoch: charge %+v, want %+v", at, want)
	}
}

// A start in the past is refused; a start equal to now is allowed.
func TestNewEpochRefusesAPastStart(t *testing.T) {
	now := time.Unix(1_000, 0)
	if _, err := NewEpoch(now.Add(-time.Second), now); !errors.Is(err, ErrEpochInPast) {
		t.Fatalf("past start: err = %v, want ErrEpochInPast", err)
	}
	if _, err := NewEpoch(now, now); err != nil {
		t.Fatalf("start equal to now: err = %v", err)
	}
}

// Overflow inside a charged period is still an error, not a wrapped charge.
func TestSetEpochStillRefusesOverflow(t *testing.T) {
	now := time.Unix(1_000, 0)
	e, err := NewEpoch(now, now)
	if err != nil {
		t.Fatalf("NewEpoch: %v", err)
	}
	if _, err := ChargeForPeriod(e, now, testSchedule(t), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)); err == nil {
		t.Fatal("overflowing charge returned no error")
	}
}

// With the epoch set but the network switch off (the default), network egress and
// ingress are priced at zero, while CPU is still charged in the same period.
func TestNetworkIsNotChargedUntilItsOwnSwitchIsOn(t *testing.T) {
	now := time.Unix(1_000, 0)
	start := now.Add(time.Hour)
	e, err := NewEpoch(start, now)
	if err != nil {
		t.Fatalf("NewEpoch: %v", err)
	}
	if e.NetworkCharges {
		t.Fatal("the network switch must be off by default")
	}
	schedule := testSchedule(t)

	off, err := ChargeForPeriod(e, start, schedule, 10, 0, 0, 500, 500)
	if err != nil {
		t.Fatalf("switch off: %v", err)
	}
	cpuOnly, _ := ComputeCharge(schedule, 10, 0, 0, 0, 0)
	if off != cpuOnly {
		t.Fatalf("switch off: charge %+v, want the CPU-only charge %+v", off, cpuOnly)
	}

	e.NetworkCharges = true
	on, err := ChargeForPeriod(e, start, schedule, 10, 0, 0, 500, 500)
	if err != nil {
		t.Fatalf("switch on: %v", err)
	}
	withNetwork, _ := ComputeCharge(schedule, 10, 0, 0, 500, 500)
	if on != withNetwork {
		t.Fatalf("switch on: charge %+v, want %+v", on, withNetwork)
	}
}
