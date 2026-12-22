package workloadapi

import (
	"fmt"
	"strings"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// DefaultProfile is the profile every submit path used before the
// workloadctl --profile flag and the dashboard selector existed.
// COMPUTE_INTENSIVE is an arbitrary but valid choice: UNSPECIFIED is
// rejected by validateSubmission, so some concrete profile must be sent.
const DefaultProfile = sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE

// ParseProfile maps a user-facing profile name such as "memory-intensive"
// (or the enum-style "MEMORY_INTENSIVE") to its WorkloadProfile. An empty
// name selects DefaultProfile. UNSPECIFIED and unknown names are refused.
func ParseProfile(name string) (sharedv1.WorkloadProfile, error) {
	if name == "" {
		return DefaultProfile, nil
	}
	key := "WORKLOAD_PROFILE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	value, ok := sharedv1.WorkloadProfile_value[key]
	profile := sharedv1.WorkloadProfile(value)
	if !ok || profile == sharedv1.WorkloadProfile_WORKLOAD_PROFILE_UNSPECIFIED {
		return sharedv1.WorkloadProfile_WORKLOAD_PROFILE_UNSPECIFIED, fmt.Errorf("unknown workload profile %q", name)
	}
	return profile, nil
}
