package tenantclient

import (
	"fmt"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// MaxRuntime is the highest Runtime value the SDK accepts. 0 (unspecified, which
// the Agent runs as Docker) and 1 (container) are accepted, and so is 2 (VM).
const MaxRuntime = agentv1.Runtime_RUNTIME_VM

// DatabaseSpecCPUCores is the CPU of the workload around a managed database, one millicore. It runs no container:
// the database's own CPU is in its block, where ValidateDatabase holds it to at least 0.01 core.
const DatabaseSpecCPUCores float32 = 0.001

// ValidateSpecLimits refuses a spec whose limits the Agent cannot enforce, and
// names the field. Submit runs it once, before anything is signed. A function
// spec carries its memory in the function block, so its MemoryMB is not checked.
// The table in sdk/vectors/spec-acceptance.json holds the accepted and refused cases.
func ValidateSpecLimits(in SpecInputs) error {
	// The upper bounds on CPU and memory depend on each Agent's settings, so the
	// client cannot check them; it checks only the lowest order an Agent takes.
	if in.Database != nil {
		if !(in.CPUCores > 0) {
			return fmt.Errorf("tenantclient: cpu_cores must be above 0, got %g", in.CPUCores)
		}
	} else if in.Function == nil && !(in.CPUCores >= 0.01) {
		return fmt.Errorf("tenantclient: cpu_cores must be at least 0.01, got %g", in.CPUCores)
	}
	if in.Function == nil && in.MemoryMB < 1 {
		return fmt.Errorf("tenantclient: memory_mb must be at least 1, got %d", in.MemoryMB)
	}
	if in.EgressMbps < 0 {
		return fmt.Errorf("tenantclient: egress_mbps must be at least 0, got %d", in.EgressMbps)
	}
	if in.Runtime < 0 || in.Runtime > MaxRuntime {
		return fmt.Errorf("tenantclient: runtime must be 0 to %d, got %d", int32(MaxRuntime), int32(in.Runtime))
	}
	return nil
}
