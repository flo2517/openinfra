package metering

import (
	"errors"
	"time"
)

// Epoch is the owner-set metering epoch (ADR-078 §4). Usage is priced only for
// periods that start at or after it. The zero value is "not set": usage is still
// measured, but no period is charged, so merging the counters never starts billing.
type Epoch struct {
	Set   bool
	Start time.Time
	// NetworkCharges is a separate switch, off by default. Network egress and ingress
	// are not priced until traffic that stays on the host is excluded and the owner has
	// set the network rate (ADR-078 §4, decision 5). While it is off, the network
	// counters are still measured and signed, but their charge is zero.
	NetworkCharges bool
}

// ErrEpochInPast refuses an epoch start before now, so an owner cannot back-date
// charges into periods that were already issued.
var ErrEpochInPast = errors.New("metering: epoch start is in the past")

// NewEpoch builds a set epoch from an owner-chosen start.
func NewEpoch(start, now time.Time) (Epoch, error) {
	if start.Before(now) {
		return Epoch{}, ErrEpochInPast
	}
	return Epoch{Set: true, Start: start}, nil
}

// BaselineInEpoch reports whether the counters a statement adds start inside
// the epoch. They start at the previous accepted statement's period end, or,
// for the first statement, at the workload's creation. An unset epoch never
// qualifies. (MU5)
func (e Epoch) BaselineInEpoch(b Baseline) bool {
	if !e.Set {
		return false
	}
	if b.PreviousAcceptedAt != nil {
		return !b.PreviousAcceptedAt.Before(e.Start)
	}
	return !b.WorkloadCreatedAt.Before(e.Start)
}

// Charges reports whether a period starting at periodStart is priced.
func (e Epoch) Charges(periodStart time.Time) bool {
	return e.Set && !periodStart.Before(e.Start)
}

// ChargeForPeriod prices one period under the epoch: a zero charge outside it, and
// ComputeCharge inside it. The counters are the same either way; only the price changes.
func ChargeForPeriod(e Epoch, periodStart time.Time, schedule PriceSchedule, cpuCoreSeconds, ramMBSeconds, storageGBSeconds, networkEgressMB, networkIngressMB uint64) (Charge, error) {
	if !e.Charges(periodStart) {
		return Charge{}, nil
	}
	if !e.NetworkCharges {
		// The measured network figures stay in the signed evidence; only their price is zero.
		networkEgressMB, networkIngressMB = 0, 0
	}
	return ComputeCharge(schedule, cpuCoreSeconds, ramMBSeconds, storageGBSeconds, networkEgressMB, networkIngressMB)
}
