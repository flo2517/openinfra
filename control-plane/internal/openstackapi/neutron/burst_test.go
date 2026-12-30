package neutron

import "testing"

// The same figures as rate_limit.rs's
// the_policer_burst_is_a_quarter_second_of_the_rate_within_bounds.
func TestEgressBurstMatchesTheAgentsPolicer(t *testing.T) {
	for mbps, bytes := range map[int64]int64{
		1: 131_072, 100: 3_125_000, 10_000: 312_500_000, 1<<31 - 1: 1<<32 - 1, 1<<63 - 1: 1<<32 - 1,
	} {
		if got, want := egressBurstKbps(mbps), bytes*8/1000; got != want {
			t.Errorf("egressBurstKbps(%d) = %d, want %d", mbps, got, want)
		}
	}
}
