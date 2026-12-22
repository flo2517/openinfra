package main

import (
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

func TestSubmitOptionsDefaultsToTodaysProfileAndNoZone(t *testing.T) {
	zone, profile, err := submitOptions(nil)
	if err != nil || zone != "" || profile != sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE {
		t.Fatalf("submitOptions(nil) = (%q, %v, %v), want (\"\", COMPUTE_INTENSIVE, nil)", zone, profile, err)
	}
}

func TestSubmitOptionsAcceptsZoneAndProfileInAnyOrder(t *testing.T) {
	for _, extra := range [][]string{
		{"--zone", "us-east", "--profile", "memory-intensive"},
		{"--profile", "memory-intensive", "--zone", "us-east"},
	} {
		zone, profile, err := submitOptions(extra)
		if err != nil || zone != "us-east" || profile != sharedv1.WorkloadProfile_WORKLOAD_PROFILE_MEMORY_INTENSIVE {
			t.Fatalf("submitOptions(%v) = (%q, %v, %v), want (us-east, MEMORY_INTENSIVE, nil)", extra, zone, profile, err)
		}
	}
}

func TestSubmitOptionsRefusesMalformedAndUnknownOptions(t *testing.T) {
	for _, extra := range [][]string{
		{"--zone"},
		{"--profile"},
		{"--profile", ""},
		{"--profile", "gpu"},
		{"--profile", "unspecified"},
		{"--bogus", "x"},
		{"--zone", "us-east", "stray"},
	} {
		if _, _, err := submitOptions(extra); err == nil {
			t.Fatalf("submitOptions(%v) succeeded, want an error", extra)
		}
	}
}
