package scheduler

import (
	"testing"

	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

func testRanker() *Ranker {
	return NewRanker(DefaultMaxReputationScore, DefaultDefaultReputationScore)
}

func TestRankExcludesMissingEndpointNilCapabilitiesAndInsufficientResources(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 2, RamMb: 1024, StorageGb: 10}
	candidates := []Candidate{
		{ProviderID: "no-endpoint", CPUAvailableCores: 8, RAMAvailableMB: 8192, StorageAvailableGB: 100},
		{ProviderID: "no-capabilities", AgentEndpoint: "https://a:1"}, // zero-value capabilities: everything insufficient
		{ProviderID: "low-cpu", AgentEndpoint: "https://b:1", CPUAvailableCores: 1, RAMAvailableMB: 8192, StorageAvailableGB: 100},
		{ProviderID: "low-ram", AgentEndpoint: "https://c:1", CPUAvailableCores: 8, RAMAvailableMB: 512, StorageAvailableGB: 100},
		{ProviderID: "low-storage", AgentEndpoint: "https://d:1", CPUAvailableCores: 8, RAMAvailableMB: 8192, StorageAvailableGB: 1},
		{ProviderID: "fits", AgentEndpoint: "https://e:1", CPUAvailableCores: 8, RAMAvailableMB: 8192, StorageAvailableGB: 100},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)

	if decision.Selected == nil || decision.Selected.ProviderID != "fits" {
		t.Fatalf("Selected = %+v, want fits", decision.Selected)
	}
	if len(decision.Ranked) != 1 {
		t.Fatalf("expected exactly one survivor, got %+v", decision.Ranked)
	}
	excludedIDs := map[string]bool{}
	for _, e := range decision.Excluded {
		excludedIDs[e.ProviderID] = true
		if e.Reason == "" {
			t.Fatalf("exclusion for %s has no reason", e.ProviderID)
		}
	}
	for _, want := range []string{"no-endpoint", "no-capabilities", "low-cpu", "low-ram", "low-storage"} {
		if !excludedIDs[want] {
			t.Fatalf("expected %s to be excluded, excluded=%v", want, decision.Excluded)
		}
	}
}

func TestRankIsDeterministicAcrossRepeatedCalls(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		{ProviderID: "b", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 800, Storage: 800, Network: 800, Availability: 800, Reliability: 800}},
		{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 800, Storage: 800, Network: 800, Availability: 800, Reliability: 800}},
		{ProviderID: "c", AgentEndpoint: "https://c", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 800, Storage: 800, Network: 800, Availability: 800, Reliability: 800}},
	}
	ranker := testRanker()
	first := ranker.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	for i := 0; i < 20; i++ {
		again := ranker.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
		if len(again.Ranked) != len(first.Ranked) {
			t.Fatalf("run %d: ranking length changed", i)
		}
		for j := range first.Ranked {
			if again.Ranked[j] != first.Ranked[j] {
				t.Fatalf("run %d: ranking order changed at %d: %+v vs %+v", i, j, again.Ranked[j], first.Ranked[j])
			}
		}
	}
	// All three candidates are identical except ProviderID, so equal
	// scores force the tie-break: lexicographic order, a < b < c.
	if len(first.Ranked) != 3 || first.Ranked[0].ProviderID != "a" || first.Ranked[1].ProviderID != "b" || first.Ranked[2].ProviderID != "c" {
		t.Fatalf("expected deterministic lexicographic tie-break, got %+v", first.Ranked)
	}
}

func TestRankPrefersHigherReputationAtEqualResourceFit(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		{ProviderID: "low-rep", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 100, Storage: 100, Network: 100, Availability: 100, Reliability: 100}},
		{ProviderID: "high-rep", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 900, Storage: 900, Network: 900, Availability: 900, Reliability: 900}},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if decision.Selected == nil || decision.Selected.ProviderID != "high-rep" {
		t.Fatalf("Selected = %+v, want high-rep", decision.Selected)
	}
}

func TestRankTreatsUnknownReputationAsDefaultNotZero(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		// No on-chain record yet: must rank at the default score, not as
		// if it had proven itself worthless (Reputation left zero-value
		// but HasReputation is false).
		{ProviderID: "unscored", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: false},
		{ProviderID: "proven-bad", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{}},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if decision.Selected == nil || decision.Selected.ProviderID != "unscored" {
		t.Fatalf("Selected = %+v, want unscored (default beats a proven-zero record)", decision.Selected)
	}
}

// A failed chain read is not a clean record: such a provider still ranks, but not under a reputation floor.
func TestRankLeavesAnUnreadReputationOutOfAFloor(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{{ProviderID: "unread", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, ReputationUnread: true}}
	for floor, want := range map[float32]int{0: 1, 1: 0} {
		constraints := &sharedv1.WorkloadConstraints{MinReputation: floor}
		if decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, constraints, candidates); len(decision.Ranked) != want {
			t.Errorf("floor %v: %d ranked, want %d", floor, len(decision.Ranked), want)
		}
	}
}

func TestRankEnforcesMinReputationConstraint(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	constraints := &sharedv1.WorkloadConstraints{MinReputation: 700} // 0..1000 scale, see ADR note in rank.go
	candidates := []Candidate{
		{ProviderID: "below", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 600, Storage: 600, Network: 600, Availability: 600, Reliability: 600}},
		{ProviderID: "above", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, HasReputation: true, Reputation: ReputationVector{Compute: 800, Storage: 800, Network: 800, Availability: 800, Reliability: 800}},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, constraints, candidates)
	if len(decision.Ranked) != 1 || decision.Ranked[0].ProviderID != "above" {
		t.Fatalf("expected only 'above' to survive the min_reputation constraint, got %+v", decision.Ranked)
	}
	found := false
	for _, e := range decision.Excluded {
		if e.ProviderID == "below" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 'below' to be excluded, got %+v", decision.Excluded)
	}
}

func TestRankIgnoresZoneEntirelyWhenNotRequested(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		{ProviderID: "zoned", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, Zone: "us-east"},
		{ProviderID: "unzoned", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, Zone: ""},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if len(decision.Ranked) != 2 {
		t.Fatalf("expected both candidates to survive when no required_zone is set, got %+v (excluded: %+v)", decision.Ranked, decision.Excluded)
	}
}

func TestRankEnforcesRequiredZoneConstraint(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	constraints := &sharedv1.WorkloadConstraints{RequiredZone: "us-east"}
	candidates := []Candidate{
		{ProviderID: "matching-zone", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, Zone: "us-east"},
		{ProviderID: "wrong-zone", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, Zone: "us-west"},
		{ProviderID: "no-zone", AgentEndpoint: "https://c", CPUAvailableCores: 4, RAMAvailableMB: 4096, Zone: ""},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, constraints, candidates)
	if len(decision.Ranked) != 1 || decision.Ranked[0].ProviderID != "matching-zone" {
		t.Fatalf("expected only 'matching-zone' to survive the required_zone constraint, got %+v", decision.Ranked)
	}
	reasons := map[string]string{}
	for _, e := range decision.Excluded {
		reasons[e.ProviderID] = e.Reason
	}
	if reasons["wrong-zone"] != ReasonZoneMismatch {
		t.Fatalf("expected 'wrong-zone' excluded with reason %q, got %q", ReasonZoneMismatch, reasons["wrong-zone"])
	}
	// A candidate with no declared zone is excluded too, not treated as a
	// neutral default the way HasReputation is -- ADR-026 §4 is explicit
	// that this differs from the reputation convention because zone is
	// provider-declared at zero cost, unlike chain-assigned reputation.
	if reasons["no-zone"] != ReasonZoneMismatch {
		t.Fatalf("expected 'no-zone' excluded with reason %q, got %q", ReasonZoneMismatch, reasons["no-zone"])
	}
}

// ADR-033 §7 / issue #166: a real regression/reproduction test proving
// the scheduler itself refuses to offer a VM workload to a provider that
// has not reported virtualization_capable = true -- not merely that the
// Agent would have caught it anyway. This is the scheduling-layer half of
// ADR-033's fail-closed guarantee.
func TestRankEnforcesVirtualizationCapableConstraintForAVmWorkload(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	constraints := &sharedv1.WorkloadConstraints{RequiresVm: true}
	candidates := []Candidate{
		{ProviderID: "kvm-capable", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, VirtualizationCapable: true},
		{ProviderID: "kvm-incapable", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, VirtualizationCapable: false},
		// A provider that never even sets the field (e.g. an Agent build
		// predating ADR-033, or a probe that returned an inconclusive
		// result) has VirtualizationCapable's Go zero value, false --
		// exercised as its own candidate to make sure "absent" is treated
		// identically to "explicitly false", never as "unknown, try
		// anyway".
		{ProviderID: "field-never-set", AgentEndpoint: "https://c", CPUAvailableCores: 4, RAMAvailableMB: 4096},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, constraints, candidates)

	if len(decision.Ranked) != 1 || decision.Ranked[0].ProviderID != "kvm-capable" {
		t.Fatalf("expected only 'kvm-capable' to survive a requires_vm workload, got %+v (excluded: %+v)", decision.Ranked, decision.Excluded)
	}
	if decision.Selected == nil || decision.Selected.ProviderID != "kvm-capable" {
		t.Fatalf("Selected = %+v, want kvm-capable", decision.Selected)
	}
	reasons := map[string]string{}
	for _, e := range decision.Excluded {
		reasons[e.ProviderID] = e.Reason
	}
	for _, want := range []string{"kvm-incapable", "field-never-set"} {
		if reasons[want] != ReasonVmIncapable {
			t.Fatalf("expected %q excluded with reason %q, got %q", want, ReasonVmIncapable, reasons[want])
		}
	}
}

// The mirror image of the above: an ordinary (non-VM) workload must not
// be affected by virtualization_capable at all -- a provider that never
// advertised it is perfectly eligible for a container workload.
func TestRankIgnoresVirtualizationCapableWhenTheWorkloadDoesNotRequireAVm(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		{ProviderID: "kvm-capable", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, VirtualizationCapable: true},
		{ProviderID: "kvm-incapable", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, VirtualizationCapable: false},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if len(decision.Ranked) != 2 {
		t.Fatalf("expected both candidates to survive an ordinary container workload, got %+v (excluded: %+v)", decision.Ranked, decision.Excluded)
	}
}

func TestRankReturnsNoSelectionWhenEverythingIsExcluded(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 100, RamMb: 100_000}
	candidates := []Candidate{
		{ProviderID: "too-small", AgentEndpoint: "https://a", CPUAvailableCores: 1, RAMAvailableMB: 512},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if decision.Selected != nil {
		t.Fatalf("expected no selection, got %+v", decision.Selected)
	}
	if len(decision.Excluded) != 1 {
		t.Fatalf("expected the sole candidate excluded with a reason, got %+v", decision.Excluded)
	}
}

func TestRankHandlesUnspecifiedRequirementsGracefully(t *testing.T) {
	// A workload requesting zero storage must not be excluded for
	// "insufficient storage" against a provider reporting zero available.
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256, StorageGb: 0}
	candidates := []Candidate{
		{ProviderID: "no-storage-reported", AgentEndpoint: "https://a", CPUAvailableCores: 2, RAMAvailableMB: 1024, StorageAvailableGB: 0},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if decision.Selected == nil {
		t.Fatalf("a zero storage requirement must not exclude a provider with zero storage reported: %+v", decision.Excluded)
	}
}

func TestFitBpsClampsAtFullMarksAndNeverExceeds(t *testing.T) {
	cases := []struct {
		available, required int64
		wantBps             uint32
		wantOK              bool
	}{
		{available: 0, required: 0, wantBps: 10_000, wantOK: true},
		{available: 10, required: 0, wantBps: 10_000, wantOK: true},
		{available: 5, required: 10, wantBps: 0, wantOK: false},
		{available: 10, required: 10, wantBps: 10_000, wantOK: true},
		{available: 20, required: 10, wantBps: 10_000, wantOK: true}, // extra headroom is not rewarded beyond 10_000
		{available: 5, required: 10, wantBps: 0, wantOK: false},
	}
	for _, c := range cases {
		bps, ok := fitBps(c.available, c.required)
		if bps != c.wantBps || ok != c.wantOK {
			t.Errorf("fitBps(%d, %d) = (%d, %v), want (%d, %v)", c.available, c.required, bps, ok, c.wantBps, c.wantOK)
		}
	}
}

func TestProfileWeightsSumToTenThousand(t *testing.T) {
	// The documentation on ProfileWeights promises this; a typo that
	// breaks it should fail the build, not silently skew every ranking.
	for profile, weights := range DefaultProfileWeights {
		if weights.ResourceBps+weights.ReputationBps != 10_000 {
			t.Errorf("profile %v: ResourceBps+ReputationBps = %d, want 10_000", profile, weights.ResourceBps+weights.ReputationBps)
		}
		dimensionSum := weights.ComputeBps + weights.StorageBps + weights.NetworkBps + weights.AvailabilityBps + weights.ReliabilityBps
		if dimensionSum != 10_000 {
			t.Errorf("profile %v: reputation dimension weights sum to %d, want 10_000", profile, dimensionSum)
		}
	}
	if fallbackWeights.ResourceBps+fallbackWeights.ReputationBps != 10_000 {
		t.Error("fallbackWeights.ResourceBps+ReputationBps != 10_000")
	}
	dimensionSum := fallbackWeights.ComputeBps + fallbackWeights.StorageBps + fallbackWeights.NetworkBps + fallbackWeights.AvailabilityBps + fallbackWeights.ReliabilityBps
	if dimensionSum != 10_000 {
		t.Error("fallbackWeights dimension weights do not sum to 10_000")
	}
}

func TestRankExcludesInsufficientBandwidthOnlyWhenRequested(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{
		Cpu: 1, RamMb: 512,
		Bandwidth: &sharedv1.Bandwidth{IngressMbps: 100, EgressMbps: 50},
	}
	candidates := []Candidate{
		{ProviderID: "no-bandwidth-declared", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096},
		{ProviderID: "insufficient-egress", AgentEndpoint: "https://b", CPUAvailableCores: 4, RAMAvailableMB: 4096, IngressTotalMbps: 200, EgressTotalMbps: 10},
		{ProviderID: "fits", AgentEndpoint: "https://c", CPUAvailableCores: 4, RAMAvailableMB: 4096, IngressTotalMbps: 200, EgressTotalMbps: 100},
	}
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)

	if decision.Selected == nil || decision.Selected.ProviderID != "fits" {
		t.Fatalf("Selected = %+v, want fits", decision.Selected)
	}
	excludedIDs := map[string]bool{}
	for _, e := range decision.Excluded {
		excludedIDs[e.ProviderID] = true
	}
	for _, want := range []string{"no-bandwidth-declared", "insufficient-egress"} {
		if !excludedIDs[want] {
			t.Fatalf("expected %s to be excluded for insufficient bandwidth, excluded=%v", want, decision.Excluded)
		}
	}
}

func TestRankIgnoresBandwidthEntirelyWhenNotRequested(t *testing.T) {
	// A workload with no bandwidth requirement must select the same
	// winner and produce the same score as before bandwidth existed --
	// bandwidth must never silently dilute cpu/ram/storage's weight in
	// the resource-fit average for workloads that don't care about it.
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidateWithoutBandwidth := Candidate{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096}
	candidateWithZeroBandwidth := Candidate{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, IngressTotalMbps: 0, EgressTotalMbps: 0}

	withoutBandwidth := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, []Candidate{candidateWithoutBandwidth})
	withZeroBandwidth := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, []Candidate{candidateWithZeroBandwidth})

	if withoutBandwidth.Selected == nil || withZeroBandwidth.Selected == nil {
		t.Fatalf("expected both to select, got %+v and %+v", withoutBandwidth.Selected, withZeroBandwidth.Selected)
	}
	if withoutBandwidth.Selected.ResourceFitBps != withZeroBandwidth.Selected.ResourceFitBps {
		t.Fatalf("ResourceFitBps differs by bandwidth alone: %d vs %d", withoutBandwidth.Selected.ResourceFitBps, withZeroBandwidth.Selected.ResourceFitBps)
	}
}

func TestRankAppliesWireGuardOverheadOnlyWhenOverlayEnabled(t *testing.T) {
	// Both candidates declare exactly the requested bandwidth (a tight
	// fit). Without overlay accounting that is a perfect 10_000bps fit;
	// with it, the requirement can no longer be fully covered by the raw
	// total once WireGuard's overhead is taken into account.
	requirements := &sharedv1.ResourceRequirements{
		Cpu: 1, RamMb: 512,
		Bandwidth: &sharedv1.Bandwidth{IngressMbps: 1000, EgressMbps: 1000},
	}
	candidates := []Candidate{
		{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, IngressTotalMbps: 1000, EgressTotalMbps: 1000},
	}

	overlayOff := testRanker()
	withoutOverlay := overlayOff.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if withoutOverlay.Selected == nil {
		t.Fatalf("expected a selection with overlay disabled, got %+v", withoutOverlay.Excluded)
	}
	if withoutOverlay.Selected.ResourceFitBps != 10_000 {
		t.Fatalf("overlay disabled: expected a full 10_000bps resource fit, got %d", withoutOverlay.Selected.ResourceFitBps)
	}

	overlayOn := testRanker()
	overlayOn.SetWireGuardOverlayEnabled(true)
	withOverlay := overlayOn.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if len(withOverlay.Ranked) != 0 || withOverlay.Selected != nil {
		t.Fatalf("overlay enabled: expected the tight-fit candidate excluded once overhead is accounted for, got selected=%+v ranked=%+v", withOverlay.Selected, withOverlay.Ranked)
	}
	found := false
	for _, e := range withOverlay.Excluded {
		if e.ProviderID == "a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected candidate 'a' excluded for insufficient bandwidth once overhead is accounted for, got %+v", withOverlay.Excluded)
	}
}

func TestRankAppliesWireGuardOverheadToBothIngressAndEgressConsistently(t *testing.T) {
	// A candidate with generous headroom on both directions should still
	// fit once overhead shaves a fixed fraction off both, and the two
	// fit scores should move together (same formula applied to each).
	requirements := &sharedv1.ResourceRequirements{
		Cpu: 1, RamMb: 512,
		Bandwidth: &sharedv1.Bandwidth{IngressMbps: 900, EgressMbps: 900},
	}
	candidates := []Candidate{
		{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096, IngressTotalMbps: 1000, EgressTotalMbps: 1000},
	}
	ranker := testRanker()
	ranker.SetWireGuardOverlayEnabled(true)
	decision := ranker.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, requirements, nil, candidates)
	if decision.Selected == nil {
		t.Fatalf("expected a selection, got excluded=%+v", decision.Excluded)
	}
	// 1000 * (1500-60)/1500 = 960 effective Mbps in each direction; against
	// a 900 requirement that is fitBps(960, 900) = 960*10_000/900, clamped
	// to 10_000 -- still a fit, just with less headroom than the raw total
	// would suggest, and identical for both directions since the same
	// formula and inputs apply to ingress and egress alike.
	if decision.Selected.ResourceFitBps != 10_000 {
		t.Fatalf("expected the candidate to still fit both directions with headroom to spare, got ResourceFitBps=%d", decision.Selected.ResourceFitBps)
	}
}

func TestWireGuardEffectiveMbpsIsExactIntegerArithmeticWithNoOverflowOrNegativeSurprises(t *testing.T) {
	cases := []struct {
		totalMbps int64
		want      int64
	}{
		{totalMbps: 0, want: 0},
		{totalMbps: -5, want: -5}, // defensively unchanged, never produced in practice
		{totalMbps: 1500, want: 1440},
		{totalMbps: 1000, want: 960},
		{totalMbps: 1, want: 0}, // rounds down to zero rather than negative or fractional
	}
	for _, c := range cases {
		got := WireGuardEffectiveMbps(c.totalMbps)
		if got != c.want {
			t.Errorf("WireGuardEffectiveMbps(%d) = %d, want %d", c.totalMbps, got, c.want)
		}
	}
}

func TestRankUsesFallbackWeightsForAnUnknownProfile(t *testing.T) {
	requirements := &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 512}
	candidates := []Candidate{
		{ProviderID: "a", AgentEndpoint: "https://a", CPUAvailableCores: 4, RAMAvailableMB: 4096},
	}
	// WORKLOAD_PROFILE_UNSPECIFIED has no entry in DefaultProfileWeights.
	decision := testRanker().Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_UNSPECIFIED, requirements, nil, candidates)
	if decision.Selected == nil {
		t.Fatal("expected the fallback weights to still produce a valid score, not a panic or empty result")
	}
}
