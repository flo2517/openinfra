package metering

import (
	"math"
	"math/bits"
	"time"
)

// Usage is one value for each of the six metering counters. A statement signs
// the totals its lease has reached since it began (ADR-029 Amendment 1), so a
// lost statement is covered by the next one.
type Usage struct {
	CPUCoreSeconds, RAMMBSeconds, StorageGBSeconds uint64
	NetworkEgressMB, NetworkIngressMB, GPUSeconds  uint64
}

// Since returns what these totals add to prior, the highest totals already
// accepted for the lease, and false when a total is below it. As on chain,
// the two network directions are compared as one figure, and a sum too large
// for it is refused.
func (totals Usage) Since(prior Usage) (Usage, bool) {
	network := totals.NetworkEgressMB + totals.NetworkIngressMB
	priorNetwork := prior.NetworkEgressMB + prior.NetworkIngressMB
	if network < totals.NetworkEgressMB || priorNetwork < prior.NetworkEgressMB ||
		totals.CPUCoreSeconds < prior.CPUCoreSeconds ||
		totals.RAMMBSeconds < prior.RAMMBSeconds ||
		totals.StorageGBSeconds < prior.StorageGBSeconds ||
		network < priorNetwork ||
		totals.GPUSeconds < prior.GPUSeconds {
		return Usage{}, false
	}
	addedNetwork := network - priorNetwork
	var addedEgress uint64
	if totals.NetworkEgressMB > prior.NetworkEgressMB {
		addedEgress = min(totals.NetworkEgressMB-prior.NetworkEgressMB, addedNetwork)
	}
	return Usage{
		CPUCoreSeconds:   totals.CPUCoreSeconds - prior.CPUCoreSeconds,
		RAMMBSeconds:     totals.RAMMBSeconds - prior.RAMMBSeconds,
		StorageGBSeconds: totals.StorageGBSeconds - prior.StorageGBSeconds,
		NetworkEgressMB:  addedEgress,
		NetworkIngressMB: addedNetwork - addedEgress,
		GPUSeconds:       totals.GPUSeconds - prior.GPUSeconds,
	}, true
}

// IsZero reports whether no total moved: every counter, network and GPU
// included, is zero. MU4: a statement whose added counters are all zero
// proves nothing the stored one does not.
func (totals Usage) IsZero() bool {
	return totals == (Usage{})
}

// Reservation is what a workload reserved on its provider.
type Reservation struct {
	CPUMillicores, RAMMB, StorageGB uint64
	IngressMbps, EgressMbps         uint64
}

// Limit is the most a lease can be billed in all, per priced counter. Network
// is egress and ingress together.
type Limit struct {
	CPUCoreSeconds, RAMMBSeconds, StorageGBSeconds, NetworkMB uint64
}

// Over returns the most this reservation can have used in elapsed, counted in
// whole seconds. Network with no reserved bandwidth is not billed.
func (r Reservation) Over(elapsed time.Duration) Limit {
	var seconds uint64
	if elapsed > 0 {
		seconds = uint64(elapsed / time.Second)
	}
	return Limit{
		CPUCoreSeconds:   saturatingMul(r.CPUMillicores, seconds) / 1000,
		RAMMBSeconds:     saturatingMul(r.RAMMB, seconds),
		StorageGBSeconds: saturatingMul(r.StorageGB, seconds),
		// Megabits to megabytes, rounded in the provider's favour.
		NetworkMB: saturatingMul(r.IngressMbps+r.EgressMbps, seconds) / 8,
	}
}

// BillingBound is what limits the billing of a workload: its reservation, over
// the time it ran.
type BillingBound struct {
	Reservation Reservation
	// Runs are the intervals it ran, each closed, up to when the statement was
	// received.
	Runs []Run
}

// ran returns how long the workload ran after since.
func (b BillingBound) ran(since time.Time) time.Duration {
	var total time.Duration
	for _, run := range b.Runs {
		from := run.From
		if since.After(from) {
			from = since
		}
		if run.To.After(from) {
			total += run.To.Sub(from)
		}
	}
	return total
}

// InAll is the most the lease can be billed for all its statements together.
func (b BillingBound) InAll() Limit {
	return b.Reservation.Over(b.ran(time.Time{}))
}

// Since is the most one statement can add, when previous is the baseline of the
// last accepted one, or nil for the first. Time before the baseline, used or
// not, is never billed by a later statement.
func (b BillingBound) Since(previous *time.Time) Limit {
	if previous == nil {
		return b.InAll()
	}
	return b.Reservation.Over(b.ran(*previous))
}

// AtMost returns usage held down to limit, counter by counter.
func (usage Usage) AtMost(limit Limit) Usage {
	network := min(usage.NetworkEgressMB+usage.NetworkIngressMB, limit.NetworkMB)
	usage.CPUCoreSeconds = min(usage.CPUCoreSeconds, limit.CPUCoreSeconds)
	usage.RAMMBSeconds = min(usage.RAMMBSeconds, limit.RAMMBSeconds)
	usage.StorageGBSeconds = min(usage.StorageGBSeconds, limit.StorageGBSeconds)
	usage.NetworkEgressMB = min(usage.NetworkEgressMB, network)
	usage.NetworkIngressMB = network - usage.NetworkEgressMB
	return usage
}

// Billable returns what to bill for these signed totals: what they reach
// within limit, less what the lease was already billed. Each counter is at
// least zero. GPU is not priced and has no limit.
func (totals Usage) Billable(limit Limit, billed Usage) Usage {
	network := min(totals.NetworkEgressMB+totals.NetworkIngressMB, limit.NetworkMB)
	addedNetwork := above(network, billed.NetworkEgressMB+billed.NetworkIngressMB)
	addedEgress := min(above(totals.NetworkEgressMB, billed.NetworkEgressMB), addedNetwork)
	return Usage{
		CPUCoreSeconds:   above(min(totals.CPUCoreSeconds, limit.CPUCoreSeconds), billed.CPUCoreSeconds),
		RAMMBSeconds:     above(min(totals.RAMMBSeconds, limit.RAMMBSeconds), billed.RAMMBSeconds),
		StorageGBSeconds: above(min(totals.StorageGBSeconds, limit.StorageGBSeconds), billed.StorageGBSeconds),
		NetworkEgressMB:  addedEgress,
		NetworkIngressMB: addedNetwork - addedEgress,
		GPUSeconds:       above(totals.GPUSeconds, billed.GPUSeconds),
	}
}

// above returns how far a is above b, and zero when it is not.
func above(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

func saturatingMul(a, b uint64) uint64 {
	high, low := bits.Mul64(a, b)
	if high != 0 {
		return math.MaxUint64
	}
	return low
}
