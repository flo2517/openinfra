package main

import "testing"

// VH51: a VM is refused a fraction of a vCPU or a GPU before anything is signed.
func TestAVmTakesWholeVCPUsAndNoGPU(t *testing.T) {
	if err := vmResources(1500, 0); err == nil {
		t.Fatal("1500 millicores must be refused for a VM")
	}
	if err := vmResources(1000, 0); err != nil {
		t.Fatalf("one whole vCPU must pass: %v", err)
	}
	if err := vmResources(2000, 1); err == nil {
		t.Fatal("a GPU must be refused for a VM")
	}
}
