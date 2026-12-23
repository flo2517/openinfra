package metering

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
