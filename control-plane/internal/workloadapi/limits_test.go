package workloadapi

import (
	"math"
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// What can't be placed or enforced as ordered is refused at the submission.
func TestSubmitRefusesLimitsThatWouldNotHold(t *testing.T) {
	cpu := func(cores float32) func(*sharedv1.WorkloadDefinition) {
		return func(d *sharedv1.WorkloadDefinition) { d.Requirements.Cpu = cores }
	}
	constraint := func(c *sharedv1.WorkloadConstraints) func(*sharedv1.WorkloadDefinition) {
		return func(d *sharedv1.WorkloadDefinition) { d.Constraints = c }
	}
	for name, test := range map[string]struct {
		change func(*sharedv1.WorkloadDefinition)
		want   codes.Code
	}{
		"smallest CPU":         {cpu(0.01), codes.OK},
		"CPU below 0.01 core":  {cpu(0.009), codes.InvalidArgument},
		"CPU of almost 0":      {cpu(1e-10), codes.InvalidArgument},
		"CPU beyond an int64":  {cpu(1e30), codes.InvalidArgument},
		"largest finite CPU":   {cpu(math.MaxFloat32), codes.InvalidArgument},
		"no floor":             {constraint(&sharedv1.WorkloadConstraints{RequiredZone: "eu"}), codes.OK},
		"a floor":              {constraint(&sharedv1.WorkloadConstraints{MinReputation: 505}), codes.OK},
		"a floor as a part":    {constraint(&sharedv1.WorkloadConstraints{MinReputation: 0.5}), codes.InvalidArgument},
		"a floor above 1000":   {constraint(&sharedv1.WorkloadConstraints{MinReputation: 429497}), codes.InvalidArgument},
		"a negative floor":     {constraint(&sharedv1.WorkloadConstraints{MinReputation: -1}), codes.InvalidArgument},
		"a floor not a number": {constraint(&sharedv1.WorkloadConstraints{MinReputation: float32(math.NaN())}), codes.InvalidArgument},
		"a price":              {constraint(&sharedv1.WorkloadConstraints{MaxPrice: 1}), codes.InvalidArgument},
		"a latency":            {constraint(&sharedv1.WorkloadConstraints{MaxLatencyMs: 1}), codes.InvalidArgument},
	} {
		request := validRequest()
		test.change(request.Definition)
		_, err := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{}).SubmitWorkload(ownerCtx(), request)
		if status.Code(err) != test.want {
			t.Errorf("%s: %v, want %s", name, err, test.want)
		}
	}
}
