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
	return ComputeCharge(schedule, cpuCoreSeconds, ramMBSeconds, storageGBSeconds, networkEgressMB, networkIngressMB)
}
