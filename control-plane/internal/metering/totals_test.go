package metering

import (
	"math"
	"testing"
)

func TestUsageSince(t *testing.T) {
	prior := Usage{CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 30, NetworkEgressMB: 4, NetworkIngressMB: 6, GPUSeconds: 5}

	added, ok := Usage{CPUCoreSeconds: 15, RAMMBSeconds: 20, StorageGBSeconds: 31, NetworkEgressMB: 7, NetworkIngressMB: 8, GPUSeconds: 5}.Since(prior)
	if !ok || added != (Usage{CPUCoreSeconds: 5, StorageGBSeconds: 1, NetworkEgressMB: 3, NetworkIngressMB: 2}) {
		t.Fatalf("added = %+v ok = %v", added, ok)
	}

	// An Agent that recovered from the chain has one network figure to start
	// from, so the split between directions may move.
	added, ok = Usage{CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 30, NetworkEgressMB: 12, GPUSeconds: 5}.Since(prior)
	if !ok || added != (Usage{NetworkEgressMB: 2}) {
		t.Fatalf("moved split: added = %+v ok = %v", added, ok)
	}

	for name, lower := range map[string]Usage{
		"cpu":     {CPUCoreSeconds: 9, RAMMBSeconds: 20, StorageGBSeconds: 30, NetworkEgressMB: 10, GPUSeconds: 5},
		"ram":     {CPUCoreSeconds: 10, RAMMBSeconds: 19, StorageGBSeconds: 30, NetworkEgressMB: 10, GPUSeconds: 5},
		"storage": {CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 29, NetworkEgressMB: 10, GPUSeconds: 5},
		"network": {CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 30, NetworkEgressMB: 9, GPUSeconds: 5},
		"gpu":     {CPUCoreSeconds: 10, RAMMBSeconds: 20, StorageGBSeconds: 30, NetworkEgressMB: 10, GPUSeconds: 4},
	} {
		if _, ok := lower.Since(prior); ok {
			t.Errorf("%s: a lower total was accepted", name)
		}
	}
}

func TestSinceRefusesANetworkSumThatDoesNotFit(t *testing.T) {
	wrapping := Usage{NetworkEgressMB: math.MaxUint64, NetworkIngressMB: 2}
	if _, ok := wrapping.Since(Usage{}); ok {
		t.Error("a wrapped total was accepted")
	}
	if _, ok := (Usage{NetworkEgressMB: 1}).Since(wrapping); ok {
		t.Error("a wrapped prior total was accepted")
	}
}
