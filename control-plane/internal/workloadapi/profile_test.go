package workloadapi

import (
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

func TestParseProfileDefaultsToTodaysValueWhenUnset(t *testing.T) {
	got, err := ParseProfile("")
	if err != nil {
		t.Fatalf("ParseProfile(\"\") error: %v", err)
	}
	if got != sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE {
		t.Fatalf("ParseProfile(\"\") = %v, want COMPUTE_INTENSIVE (the value submit used before the flag)", got)
	}
}

func TestParseProfileAcceptsDashedAndEnumNames(t *testing.T) {
	cases := map[string]sharedv1.WorkloadProfile{
		"compute-intensive": sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE,
		"memory-intensive":  sharedv1.WorkloadProfile_WORKLOAD_PROFILE_MEMORY_INTENSIVE,
		"storage-intensive": sharedv1.WorkloadProfile_WORKLOAD_PROFILE_STORAGE_INTENSIVE,
		"latency-sensitive": sharedv1.WorkloadProfile_WORKLOAD_PROFILE_LATENCY_SENSITIVE,
		"MEMORY_INTENSIVE":  sharedv1.WorkloadProfile_WORKLOAD_PROFILE_MEMORY_INTENSIVE,
	}
	for name, want := range cases {
		got, err := ParseProfile(name)
		if err != nil || got != want {
			t.Fatalf("ParseProfile(%q) = (%v, %v), want (%v, nil)", name, got, err, want)
		}
	}
}

func TestParseProfileRefusesUnspecifiedAndUnknownNames(t *testing.T) {
	for _, name := range []string{"unspecified", "UNSPECIFIED", "gpu", "compute"} {
		if _, err := ParseProfile(name); err == nil {
			t.Fatalf("ParseProfile(%q) succeeded, want an error", name)
		}
	}
}
