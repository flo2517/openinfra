package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/scheduler"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

func testRanker() *scheduler.Ranker {
	return scheduler.NewRanker(scheduler.DefaultMaxReputationScore, scheduler.DefaultDefaultReputationScore)
}

func TestRankableCandidatesExcludesMissingEndpointAndSelectsBestFit(t *testing.T) {
	providers := []agentmanager.SchedulableProvider{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "no-endpoint"}, Capabilities: &sharedv1.ResourceCapability{CpuAvailable: 8, RamAvailableMb: 8192}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "small", AgentEndpoint: "https://small:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuAvailable: 1, RamAvailableMb: 128}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "selected", AgentEndpoint: "https://selected:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuAvailable: 4, RamAvailableMb: 4096, CpuTotal: 4, RamTotalMb: 4096}},
	}
	worker := NewWorker(nil, nil, nil, nil, testRanker())
	candidates, capacities := worker.rankableCandidates(context.Background(), providers)
	decision := worker.ranker.Rank(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, &sharedv1.ResourceRequirements{Cpu: 2, RamMb: 1024}, nil, candidates)
	if decision.Selected == nil {
		t.Fatal("expected a winning candidate")
	}
	if decision.Selected.ProviderID != "selected" {
		t.Fatalf("selected %q, want %q", decision.Selected.ProviderID, "selected")
	}
	if len(decision.Excluded) != 2 {
		t.Fatalf("expected both no-endpoint and small excluded, got %+v", decision.Excluded)
	}
	if capacities["selected"].TotalCPUMillicores != 4000 || capacities["selected"].TotalRAMMB != 4096 {
		t.Fatalf("unexpected capacity for selected provider: %+v", capacities["selected"])
	}
}

func TestRankableCandidatesWiresBandwidthCapacityThrough(t *testing.T) {
	providers := []agentmanager.SchedulableProvider{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "with-bandwidth", AgentEndpoint: "https://a:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096, Bandwidth: &sharedv1.Bandwidth{IngressMbps: 200, EgressMbps: 100}}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "no-bandwidth-declared", AgentEndpoint: "https://b:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096}},
	}
	worker := NewWorker(nil, nil, nil, nil, testRanker())
	candidates, capacities := worker.rankableCandidates(context.Background(), providers)

	if capacities["with-bandwidth"].TotalIngressMbps != 200 || capacities["with-bandwidth"].TotalEgressMbps != 100 {
		t.Fatalf("unexpected bandwidth capacity: %+v", capacities["with-bandwidth"])
	}
	if capacities["no-bandwidth-declared"].TotalIngressMbps != 0 || capacities["no-bandwidth-declared"].TotalEgressMbps != 0 {
		t.Fatalf("expected zero bandwidth capacity for an undeclared provider: %+v", capacities["no-bandwidth-declared"])
	}
	var found bool
	for _, c := range candidates {
		if c.ProviderID == "with-bandwidth" {
			found = true
			if c.IngressTotalMbps != 200 || c.EgressTotalMbps != 100 {
				t.Fatalf("candidate bandwidth not wired through: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("expected the with-bandwidth candidate to be present")
	}
}

// TestRankableCandidatesWiresZoneThrough covers ADR-026 §4/§5: zone is
// extracted from ResourceCapability.Zone into Candidate.Zone alongside the
// existing CPU/RAM/storage/bandwidth fields, and an undeclared zone stays
// the empty string rather than some other sentinel.
func TestRankableCandidatesWiresZoneThrough(t *testing.T) {
	providers := []agentmanager.SchedulableProvider{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "zoned", AgentEndpoint: "https://a:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096, Zone: "us-east"}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "unzoned", AgentEndpoint: "https://b:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096}},
	}
	worker := NewWorker(nil, nil, nil, nil, testRanker())
	candidates, _ := worker.rankableCandidates(context.Background(), providers)

	zones := map[string]string{}
	for _, c := range candidates {
		zones[c.ProviderID] = c.Zone
	}
	if zones["zoned"] != "us-east" {
		t.Fatalf("expected zoned candidate's Zone to be %q, got %q", "us-east", zones["zoned"])
	}
	if zones["unzoned"] != "" {
		t.Fatalf("expected unzoned candidate's Zone to be empty, got %q", zones["unzoned"])
	}
}

// TestRankableCandidatesWiresVirtualizationCapableThrough covers ADR-033
// §7 / issue #166: rankableCandidates must carry
// ResourceCapability.virtualization_capable through to
// scheduler.Candidate exactly as it arrived on the wire -- no
// transformation, no default substitution -- so scoreOne's fail-closed
// requires_vm check (rank.go) has real data to act on.
func TestRankableCandidatesWiresVirtualizationCapableThrough(t *testing.T) {
	providers := []agentmanager.SchedulableProvider{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "kvm-capable", AgentEndpoint: "https://a:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096, VirtualizationCapable: true}},
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "kvm-incapable", AgentEndpoint: "https://b:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096}},
	}
	worker := NewWorker(nil, nil, nil, nil, testRanker())
	candidates, _ := worker.rankableCandidates(context.Background(), providers)

	capable := map[string]bool{}
	for _, c := range candidates {
		capable[c.ProviderID] = c.VirtualizationCapable
	}
	if !capable["kvm-capable"] {
		t.Fatalf("expected kvm-capable candidate's VirtualizationCapable to be true, got %v", capable)
	}
	if capable["kvm-incapable"] {
		t.Fatalf("expected kvm-incapable candidate's VirtualizationCapable to be false, got %v", capable)
	}
}

// TestRankableCandidatesAppliesWireGuardOverheadToCapacityLedgerOnlyWhenOverlayActive
// covers issue #115: AssignLease's persistent, atomic capacity ledger
// (workloadapi.ProviderCapacity) must reflect the same post-overhead
// throughput ceiling scoreOne already uses for single-candidate fit
// scoring, once a WireGuard overlay is actually configured on this
// worker -- otherwise two workloads that each individually clear both
// checks can jointly reserve more than the overlay can ever deliver (the
// exact scenario #114 fixed for scoring alone). scheduler.Candidate's own
// Ingress/EgressTotalMbps must stay raw regardless, since scoreOne applies
// the same adjustment itself when the ranker is overlay-enabled --
// double-applying it here would under-score every candidate.
func TestRankableCandidatesAppliesWireGuardOverheadToCapacityLedgerOnlyWhenOverlayActive(t *testing.T) {
	providers := []agentmanager.SchedulableProvider{
		{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "with-bandwidth", AgentEndpoint: "https://a:50052"}, Capabilities: &sharedv1.ResourceCapability{CpuTotal: 4, CpuAvailable: 4, RamTotalMb: 4096, RamAvailableMb: 4096, Bandwidth: &sharedv1.Bandwidth{IngressMbps: 1000, EgressMbps: 1000}}},
	}

	withoutOverlay := NewWorker(nil, nil, nil, nil, testRanker())
	_, capacitiesNoOverlay := withoutOverlay.rankableCandidates(context.Background(), providers)
	if capacitiesNoOverlay["with-bandwidth"].TotalIngressMbps != 1000 || capacitiesNoOverlay["with-bandwidth"].TotalEgressMbps != 1000 {
		t.Fatalf("expected raw capacity with no overlay configured, got %+v", capacitiesNoOverlay["with-bandwidth"])
	}

	withOverlay := NewWorker(nil, nil, nil, nil, testRanker())
	withOverlay.SetOverlay(stubOverlay{})
	candidates, capacitiesWithOverlay := withOverlay.rankableCandidates(context.Background(), providers)
	// 1000 * (1500-60)/1500 = 960, matching scheduler.WireGuardEffectiveMbps.
	if capacitiesWithOverlay["with-bandwidth"].TotalIngressMbps != 960 || capacitiesWithOverlay["with-bandwidth"].TotalEgressMbps != 960 {
		t.Fatalf("expected overhead-adjusted capacity with overlay configured, got %+v", capacitiesWithOverlay["with-bandwidth"])
	}
	for _, c := range candidates {
		if c.ProviderID == "with-bandwidth" && (c.IngressTotalMbps != 1000 || c.EgressTotalMbps != 1000) {
			t.Fatalf("candidate bandwidth must stay raw so scoreOne doesn't double-adjust it: %+v", c)
		}
	}
}

// TestSetOverlaySyncsTheRankersWireGuardFlag pins that SetOverlay is the
// only place that needs calling: a caller that sets the overlay must never
// have to remember a second call to keep the ranker's own bandwidth
// fit-scoring in agreement with the capacity ledger SetOverlay now also
// adjusts (see SetOverlay's doc comment, issue #115).
func TestSetOverlaySyncsTheRankersWireGuardFlag(t *testing.T) {
	ranker := testRanker()
	worker := NewWorker(nil, nil, nil, nil, ranker)

	worker.SetOverlay(stubOverlay{})
	if !ranker.WireGuardOverlayEnabled {
		t.Fatal("SetOverlay(non-nil) must enable the ranker's WireGuardOverlayEnabled flag")
	}

	worker.SetOverlay(nil)
	if ranker.WireGuardOverlayEnabled {
		t.Fatal("SetOverlay(nil) must disable the ranker's WireGuardOverlayEnabled flag")
	}
}

func TestCanonicalResourceHashIsStable(t *testing.T) {
	first := canonicalResourceHash([]byte{1, 2, 3}, "image@sha256:abc")
	if first != canonicalResourceHash([]byte{1, 2, 3}, "image@sha256:abc") {
		t.Fatal("hash is not stable")
	}
	if first == canonicalResourceHash([]byte{1, 2, 3}, "other@sha256:abc") {
		t.Fatal("image is not covered by hash")
	}
}

func TestWorkerRecoversEveryPersistedBoundary(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		DurationSeconds: 60,
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := agentmanager.SchedulableProvider{
		RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)},
		Capabilities:       &sharedv1.ResourceCapability{CpuAvailable: 2, RamAvailableMb: 1024},
	}
	tests := []struct {
		state, expected string
	}{
		{"REQUESTED", "begin-scheduling"},
		{"SCHEDULING", "assign-lease"},
		{"LEASE_PENDING", "mark-leased"},
		{"LEASED", "mark-deploying"},
		{"DEPLOYING", "mark-running"},
		{"STOPPING", "mark-stopped"},
	}
	for _, test := range tests {
		t.Run(test.state, func(t *testing.T) {
			item := workloadapi.Workload{WorkloadID: "workload", State: test.state, Definition: definition, Image: "image@sha256:digest", ProviderID: "provider", LeaseID: "42", Version: 7}
			store := &recordingStore{item: item}
			worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, successfulDispatcher{}, testRanker())
			worker.workerID = "worker-under-test"
			if err := worker.processOne(context.Background()); err != nil {
				t.Fatal(err)
			}
			if store.action != test.expected {
				t.Fatalf("action %q, want %q", store.action, test.expected)
			}
			if store.claimWorker != worker.workerID || store.mutated.Version != item.Version || store.mutated.WorkerID != worker.workerID {
				t.Fatalf("claim identity/version not propagated: %+v", store.mutated)
			}
		})
	}
}

func TestWorkerReleasesClaimThroughCASRetry(t *testing.T) {
	item := workloadapi.Workload{WorkloadID: "workload", State: "SCHEDULING", Definition: []byte("invalid"), Version: 11}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.workerID = "recovery-worker"
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("invalid definition must fail")
	}
	if store.action != "retry" || store.mutated.Version != 11 || store.mutated.WorkerID != worker.workerID {
		t.Fatalf("retry did not retain the claimed CAS identity: %+v", store.mutated)
	}
}

// TestRetryMarksWorkloadFailedOnceRetryPolicyMaxAttemptsIsReached is
// issue #138's core fix: a workload that has already exhausted
// RetryPolicy.MaxAttempts-1 attempts must, on its next failure, be marked
// FAILED instead of re-queued forever against what may be a permanently
// dead provider.
func TestRetryMarksWorkloadFailedOnceRetryPolicyMaxAttemptsIsReached(t *testing.T) {
	item := workloadapi.Workload{WorkloadID: "workload", State: "SCHEDULING", Definition: []byte("invalid"), Version: 11, AttemptCount: 2}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	worker.workerID = "recovery-worker"
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("invalid definition must still surface an error even on the terminal path")
	}
	if store.action != "mark-failed" {
		t.Fatalf("action = %q, want mark-failed: attempt 3 of MaxAttempts 3 must be terminal", store.action)
	}
	if store.mutated.Version != 11 || store.mutated.WorkerID != worker.workerID {
		t.Fatalf("mark-failed did not retain the claimed CAS identity: %+v", store.mutated)
	}
}

// TestRetryStaysNonTerminalBelowMaxAttempts is the companion boundary case:
// one attempt short of the cap must still retry normally, not jump to
// FAILED early.
func TestRetryStaysNonTerminalBelowMaxAttempts(t *testing.T) {
	item := workloadapi.Workload{WorkloadID: "workload", State: "SCHEDULING", Definition: []byte("invalid"), Version: 11, AttemptCount: 1}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Second, MaxBackoff: time.Minute})
	worker.workerID = "recovery-worker"
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("invalid definition must fail")
	}
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry: attempt 2 of MaxAttempts 3 must not yet be terminal", store.action)
	}
	if store.mutated.Version != 11 || store.mutated.WorkerID != worker.workerID {
		t.Fatalf("retry did not retain the claimed CAS identity: %+v", store.mutated)
	}
}

// TestRetrySucceedingBeforeCapDoesNotTerminate is the no-regression case:
// a workload that has already accumulated most of its retry budget (here,
// 9 of the default 10 attempts) but then succeeds on its next step must
// reach its normal success transition -- a high attempt_count alone must
// never terminate a workload outside of the retry() path itself.
func TestRetrySucceedingBeforeCapDoesNotTerminate(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{Requirements: &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256}})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, ProviderID: "provider", LeaseID: "42", Version: 4, AttemptCount: 9}
	store := &recordingStore{item: item}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, successfulDispatcher{}, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-running" {
		t.Fatalf("action = %q, want mark-running: a successful deploy must not be affected by a high attempt_count", store.action)
	}
}

// TestBackoffForDoublesAndCapsAtMaxBackoff pins retry()'s delay schedule
// directly, independent of the DB-level MarkFailed/RetryLater tests.
func TestBackoffForDoublesAndCapsAtMaxBackoff(t *testing.T) {
	worker := NewWorker(nil, nil, nil, nil, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 100, BaseBackoff: time.Second, MaxBackoff: 8 * time.Second})
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{1, time.Second},
		{2, 2 * time.Second},
		{3, 4 * time.Second},
		{4, 8 * time.Second},
		{5, 8 * time.Second}, // capped
	}
	for _, c := range cases {
		if got := worker.backoffFor(c.attempt); got != c.want {
			t.Errorf("backoffFor(%d) = %v, want %v", c.attempt, got, c.want)
		}
	}
}

func TestDeployRetryReconcilesStatusBeforeIdempotentReplay(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{Requirements: &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256}})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, ProviderID: "provider", LeaseID: "42", Version: 4, AttemptCount: 1}
	store := &recordingStore{item: item}
	dispatcher := &reconcilingDispatcher{}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := dispatcher.calls; len(got) != 2 || got[0] != "status" || got[1] != "deploy" {
		t.Fatalf("calls = %v, want status before deploy", got)
	}
}

// TestDeployingCarriesReservedEgressMbpsIntoTheDeployRequest is ADR-025
// §3's control-plane-side wiring: DEPLOYING must carry the workload's
// declared Bandwidth.EgressMbps (WorkloadDefinition.Requirements,
// scheduling-side) through into DeployRequest.Limits.EgressMbps (agent-
// executor's tc-enforcement input) unchanged, and must degrade to 0 --
// "no reservation, no tc rule" -- when the workload declared no
// bandwidth requirement at all, never a hard failure.
func TestDeployingCarriesReservedEgressMbpsIntoTheDeployRequest(t *testing.T) {
	tests := []struct {
		name         string
		requirements *sharedv1.ResourceRequirements
		want         int32
	}{
		{"with bandwidth requirement", &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256, Bandwidth: &sharedv1.Bandwidth{EgressMbps: 75}}, 75},
		{"without bandwidth requirement", &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256}, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{Requirements: test.requirements})
			if err != nil {
				t.Fatal(err)
			}
			item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, ProviderID: "provider", LeaseID: "42", Version: 1}
			store := &recordingStore{item: item}
			provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
			dispatcher := &capturingDispatcher{}
			worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
			if err := worker.processOne(context.Background()); err != nil {
				t.Fatal(err)
			}
			if dispatcher.request == nil {
				t.Fatal("no DeployRequest captured")
			}
			if got := dispatcher.request.Limits.EgressMbps; got != test.want {
				t.Fatalf("EgressMbps = %d, want %d", got, test.want)
			}
		})
	}
}

// TestDeployingCarriesLeaseEndIntoTheDeployRequest is ADR-028 §3's
// control-plane-side wiring: DEPLOYING must populate DeployRequest.LeaseEnd
// from the workload's own duration_seconds, computed from "now" at dispatch
// time -- the same value driving the WireGuard overlay's own expiry
// (worker.go's definitionExpiry), so the Agent has a real basis to enforce
// its own local lease-expiry policy (ADR-028 §3) even though this ADR adds
// no persisted wall-clock lease_end column of its own.
func TestDeployingCarriesLeaseEndIntoTheDeployRequest(t *testing.T) {
	const durationSeconds = 3600
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
		DurationSeconds: durationSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, ProviderID: "provider", LeaseID: "42", Version: 1}
	store := &recordingStore{item: item}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	dispatcher := &capturingDispatcher{}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	before := time.Now().UTC()
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC()
	if dispatcher.request == nil {
		t.Fatal("no DeployRequest captured")
	}
	if dispatcher.request.LeaseEnd == nil {
		t.Fatal("LeaseEnd is nil, want a populated timestamp")
	}
	leaseEnd := dispatcher.request.LeaseEnd.AsTime()
	if leaseEnd.Before(before.Add(durationSeconds*time.Second)) || leaseEnd.After(after.Add(durationSeconds*time.Second)) {
		t.Fatalf("LeaseEnd = %s, want within [%s, %s]", leaseEnd, before.Add(durationSeconds*time.Second), after.Add(durationSeconds*time.Second))
	}
}

// TestDeployingCarriesTheHashedDefinitionIntoTheDeployRequest pins ADR-044 §3
// check 2's Control Plane half: the pushed DeployRequest carries the exact
// definition bytes the lease's resource_hash was computed over, so a
// verify-mode Agent can re-derive that hash. Without it the Agent refuses
// every push as workload_definition_missing.
func TestDeployingCarriesTheHashedDefinitionIntoTheDeployRequest(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
		DurationSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, Image: "registry.example/app:1", ProviderID: "provider", LeaseID: "42", Version: 1}
	store := &recordingStore{item: item}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	dispatcher := &capturingDispatcher{}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dispatcher.request == nil {
		t.Fatal("no DeployRequest captured")
	}
	if !bytes.Equal(dispatcher.request.WorkloadDefinition, definition) {
		t.Fatalf("WorkloadDefinition = %x, want the stored definition bytes %x", dispatcher.request.WorkloadDefinition, definition)
	}
	if got, want := canonicalResourceHash(dispatcher.request.WorkloadDefinition, dispatcher.request.Image), canonicalResourceHash(definition, item.Image); got != want {
		t.Fatalf("the request's (definition, image) hash %x != the lease commitment %x", got, want)
	}
}

// TestDeployingBuildsAVmFlavoredDeployRequestWhenRequiresVmIsSet covers
// ADR-033 §9 / issues #166/#168's orchestrator-side dispatch: a workload
// whose definition.constraints.requires_vm is true must reach the Agent
// as RUNTIME_VM with its qcow2 URL/digest on the sibling VmSpec message,
// never as an ordinary Docker DeployRequest that would misinterpret the
// qcow2 URL as an OCI image reference.
func TestDeployingBuildsAVmFlavoredDeployRequestWhenRequiresVmIsSet(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		Requirements: &sharedv1.ResourceRequirements{Cpu: 2, RamMb: 1024},
		Constraints:  &sharedv1.WorkloadConstraints{RequiresVm: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{
		WorkloadID:    "workload",
		State:         "DEPLOYING",
		Definition:    definition,
		Image:         "https://example.com/image.qcow2",
		VmImageSha256: strings.Repeat("a", 64),
		ProviderID:    "provider",
		LeaseID:       "42",
		Version:       1,
	}
	store := &recordingStore{item: item}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	dispatcher := &capturingDispatcher{}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dispatcher.request == nil {
		t.Fatal("no DeployRequest captured")
	}
	if dispatcher.request.Runtime != agentv1.Runtime_RUNTIME_VM {
		t.Fatalf("Runtime = %v, want RUNTIME_VM", dispatcher.request.Runtime)
	}
	if dispatcher.request.Image != "" {
		t.Fatalf("Image = %q, want empty for a VM-flavored request", dispatcher.request.Image)
	}
	if dispatcher.request.Vm == nil {
		t.Fatal("Vm is nil, want a populated VmSpec")
	}
	if dispatcher.request.Vm.VmImageUrl != "https://example.com/image.qcow2" {
		t.Fatalf("VmImageUrl = %q, want the workload's Image", dispatcher.request.Vm.VmImageUrl)
	}
	if dispatcher.request.Vm.VmImageSha256 != strings.Repeat("a", 64) {
		t.Fatalf("VmImageSha256 = %q, want the workload's VmImageSha256", dispatcher.request.Vm.VmImageSha256)
	}
}

// TestDeployingBuildsAnOrdinaryContainerDeployRequestWhenRequiresVmIsUnset
// is the regression guard for the above: a container workload (the
// overwhelming majority) must keep getting exactly the DeployRequest
// shape it got before ADR-033's routing field existed.
func TestDeployingBuildsAnOrdinaryContainerDeployRequestWhenRequiresVmIsUnset(t *testing.T) {
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		Requirements: &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
	})
	if err != nil {
		t.Fatal(err)
	}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, Image: "busybox@sha256:" + strings.Repeat("b", 64), ProviderID: "provider", LeaseID: "42", Version: 1}
	store := &recordingStore{item: item}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	dispatcher := &capturingDispatcher{}
	worker := NewWorker(store, staticDirectory{provider}, successfulLeases{}, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dispatcher.request == nil {
		t.Fatal("no DeployRequest captured")
	}
	if dispatcher.request.Runtime != agentv1.Runtime_RUNTIME_UNSPECIFIED {
		t.Fatalf("Runtime = %v, want RUNTIME_UNSPECIFIED for an ordinary container workload", dispatcher.request.Runtime)
	}
	if dispatcher.request.Image != item.Image {
		t.Fatalf("Image = %q, want %q", dispatcher.request.Image, item.Image)
	}
	if dispatcher.request.Vm != nil {
		t.Fatalf("Vm = %+v, want nil for an ordinary container workload", dispatcher.request.Vm)
	}
}

// TestNoEligibleProviderErrorSurfacesDistinctReasons covers ADR-026 §3's
// error-messaging mitigation: the NO_CAPACITY error must surface the
// distinct exclusion reasons actually seen, not just a count -- a general
// fix, not zone-specific.
func TestNoEligibleProviderErrorSurfacesDistinctReasons(t *testing.T) {
	excluded := []scheduler.Exclusion{
		{ProviderID: "a", Reason: "insufficient CPU"},
		{ProviderID: "b", Reason: "insufficient CPU"},
		{ProviderID: "c", Reason: "below workload's minimum reputation constraint"},
	}
	err := noEligibleProviderError(excluded, nil, "")
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "3 candidates excluded") {
		t.Fatalf("expected the exclusion count in the message, got %q", msg)
	}
	if !strings.Contains(msg, "insufficient CPU") || !strings.Contains(msg, "below workload's minimum reputation constraint") {
		t.Fatalf("expected both distinct reasons in the message, got %q", msg)
	}
	// "insufficient CPU" must appear exactly once despite two candidates
	// sharing it -- reasons are deduplicated, not merely concatenated.
	if strings.Count(msg, "insufficient CPU") != 1 {
		t.Fatalf("expected the reason deduplicated, got %q", msg)
	}
}

// TestNoEligibleProviderErrorBoundsDistinctReasons pins that an
// unreasonably large number of distinct reasons is capped, not printed in
// full, per maxDistinctExclusionReasons.
func TestNoEligibleProviderErrorBoundsDistinctReasons(t *testing.T) {
	var excluded []scheduler.Exclusion
	for i := 0; i < maxDistinctExclusionReasons+3; i++ {
		excluded = append(excluded, scheduler.Exclusion{ProviderID: fmt.Sprintf("p%d", i), Reason: fmt.Sprintf("reason-%d", i)})
	}
	msg := noEligibleProviderError(excluded, nil, "").Error()
	if !strings.Contains(msg, "and 3 more") {
		t.Fatalf("expected the overflow to be summarized as \"and 3 more\", got %q", msg)
	}
}

// TestNoEligibleProviderErrorBoundsZonesPresent is the zones-present
// list's own version of the test above: a large, zone-diverse candidate
// pool (the exact permissionless, free-form-zone scenario ADR-026
// targets) must not produce an unbounded "zones present: ..." list --
// found in review as a gap the reasons list above didn't have.
func TestNoEligibleProviderErrorBoundsZonesPresent(t *testing.T) {
	var excluded []scheduler.Exclusion
	var candidates []scheduler.Candidate
	for i := 0; i < maxDistinctExclusionReasons+3; i++ {
		providerID := fmt.Sprintf("p%d", i)
		excluded = append(excluded, scheduler.Exclusion{ProviderID: providerID, Reason: scheduler.ReasonZoneMismatch})
		candidates = append(candidates, scheduler.Candidate{ProviderID: providerID, Zone: fmt.Sprintf("zone-%d", i)})
	}
	msg := noEligibleProviderError(excluded, candidates, "nowhere").Error()
	if !strings.Contains(msg, "zones present:") {
		t.Fatalf("expected the zone-specific message, got %q", msg)
	}
	if !strings.Contains(msg, "and 3 more") {
		t.Fatalf("expected the zone overflow to be summarized as \"and 3 more\" (8 distinct zones, capped at %d), got %q", maxDistinctExclusionReasons, msg)
	}
}

// TestNoEligibleProviderErrorTruncatesZonesAlphabeticallyNotByIterationOrder
// pins a real bug found in review: truncating in first-seen (candidate-
// iteration) order and only then sorting the survivors can silently drop
// the one zone name a tenant actually needs to see, e.g. their own typo's
// intended target -- the sorted-looking output would hide it instead of
// revealing it. Deliberately iterates the excluded candidates in *reverse*
// alphabetical zone order, so a first-seen-then-sort implementation would
// keep "zone-h".."zone-d" and drop "zone-c".."zone-a" -- the opposite of
// what a correct dedupe-then-sort-then-truncate implementation keeps.
func TestNoEligibleProviderErrorTruncatesZonesAlphabeticallyNotByIterationOrder(t *testing.T) {
	var excluded []scheduler.Exclusion
	var candidates []scheduler.Candidate
	zonesInReverseIterationOrder := []string{"zone-h", "zone-g", "zone-f", "zone-e", "zone-d", "zone-c", "zone-b", "zone-a"}
	for i, zone := range zonesInReverseIterationOrder {
		providerID := fmt.Sprintf("p%d", i)
		excluded = append(excluded, scheduler.Exclusion{ProviderID: providerID, Reason: scheduler.ReasonZoneMismatch})
		candidates = append(candidates, scheduler.Candidate{ProviderID: providerID, Zone: zone})
	}
	msg := noEligibleProviderError(excluded, candidates, "nowhere").Error()
	if !strings.Contains(msg, "zones present: zone-a, zone-b, zone-c, zone-d, zone-e, and 3 more") {
		t.Fatalf("expected the alphabetically-first 5 zones regardless of candidate iteration order, got %q", msg)
	}
}

// TestNoEligibleProviderErrorSurfacesZonesPresentOnAllZoneMismatch covers
// ADR-026 §3's named example directly: when every exclusion is a zone
// mismatch, the message names the requested zone and the set of zones
// actually declared among the excluded candidates, deduplicated and
// sorted -- not just "zone mismatch" repeated with no further signal.
func TestNoEligibleProviderErrorSurfacesZonesPresentOnAllZoneMismatch(t *testing.T) {
	excluded := []scheduler.Exclusion{
		{ProviderID: "a", Reason: scheduler.ReasonZoneMismatch},
		{ProviderID: "b", Reason: scheduler.ReasonZoneMismatch},
		{ProviderID: "c", Reason: scheduler.ReasonZoneMismatch},
	}
	candidates := []scheduler.Candidate{
		{ProviderID: "a", Zone: "us-east"},
		{ProviderID: "b", Zone: "us-west"},
		{ProviderID: "c", Zone: "us-east"},
	}
	msg := noEligibleProviderError(excluded, candidates, "us-eas").Error()
	if !strings.Contains(msg, `requested zone "us-eas" matched none`) {
		t.Fatalf("expected the requested zone quoted in the message, got %q", msg)
	}
	if !strings.Contains(msg, "zones present: us-east, us-west") {
		t.Fatalf("expected the deduplicated, sorted set of declared zones, got %q", msg)
	}
}

// TestNoEligibleProviderErrorFallsBackWhenExclusionReasonsAreMixed pins
// that the zone-specific message only triggers when *every* exclusion is
// a zone mismatch -- a mixed set of reasons (some zone, some not) falls
// back to the general distinct-reasons summary instead.
func TestNoEligibleProviderErrorFallsBackWhenExclusionReasonsAreMixed(t *testing.T) {
	excluded := []scheduler.Exclusion{
		{ProviderID: "a", Reason: scheduler.ReasonZoneMismatch},
		{ProviderID: "b", Reason: "insufficient CPU"},
	}
	candidates := []scheduler.Candidate{
		{ProviderID: "a", Zone: "us-west"},
		{ProviderID: "b", Zone: "us-east"},
	}
	msg := noEligibleProviderError(excluded, candidates, "us-east").Error()
	if strings.Contains(msg, "zones present") {
		t.Fatalf("expected the general summary, not the zone-specific one, got %q", msg)
	}
	if !strings.Contains(msg, scheduler.ReasonZoneMismatch) || !strings.Contains(msg, "insufficient CPU") {
		t.Fatalf("expected both distinct reasons in the general summary, got %q", msg)
	}
}

type recordingStore struct {
	ordersSent          int
	orderSentErr        error
	item                workloadapi.Workload
	action, claimWorker string
	retryCode           string
	mutated             workloadapi.Workload
	onChain             onChainAssignment
	busySince           time.Time
	busyWaiting         bool
	firstRefusal        time.Time
	refused             bool
	failedMessage       string
}

type onChainAssignment struct {
	providerID   string
	leaseID      uint64
	resourceHash [32]byte
}

func (s *recordingStore) ClaimNext(_ context.Context, workerID string, _ time.Duration) (workloadapi.Workload, error) {
	s.claimWorker = workerID
	s.item.WorkerID = workerID
	return s.item, nil
}
func (s *recordingStore) record(action string, item workloadapi.Workload) {
	s.action, s.mutated = action, item
}
func (s *recordingStore) BeginScheduling(_ context.Context, item workloadapi.Workload) error {
	s.record("begin-scheduling", item)
	return nil
}
func (s *recordingStore) AssignLease(_ context.Context, item workloadapi.Workload, _ string, _ [32]byte, _ workloadapi.ProviderCapacity) (uint64, error) {
	s.record("assign-lease", item)
	return 42, nil
}
func (s *recordingStore) MarkChainOrderSent(context.Context, workloadapi.Workload) error {
	s.ordersSent++
	return s.orderSentErr
}

func (s *recordingStore) AssignOnChainLease(_ context.Context, item workloadapi.Workload, providerID string, leaseID uint64, resourceHash [32]byte) error {
	s.record("assign-onchain-lease", item)
	s.onChain = onChainAssignment{providerID: providerID, leaseID: leaseID, resourceHash: resourceHash}
	return nil
}
func (s *recordingStore) MarkLeased(_ context.Context, item workloadapi.Workload, _ uint64, _ [32]byte) error {
	s.record("mark-leased", item)
	return nil
}
func (s *recordingStore) RetryLater(_ context.Context, item workloadapi.Workload, code, _ string, _ time.Duration) error {
	s.retryCode = code
	s.record("retry", item)
	return nil
}
func (s *recordingStore) ReplaceLeaseNumber(_ context.Context, item workloadapi.Workload) error {
	s.record("replace-lease-number", item)
	return nil
}
func (s *recordingStore) RetryBusy(_ context.Context, item workloadapi.Workload, _ string, _ string, _ time.Duration) error {
	s.record("retry-busy", item)
	return nil
}
func (s *recordingStore) BusyWaitSince(_ context.Context, _ string) (time.Time, bool, error) {
	return s.busySince, s.busyWaiting, nil
}
func (s *recordingStore) FirstRefusalSince(_ context.Context, _ string) (time.Time, bool, error) {
	return s.firstRefusal, s.refused, nil
}
func (s *recordingStore) MarkFailed(_ context.Context, item workloadapi.Workload, _, message string) error {
	s.failedMessage = message
	s.record("mark-failed", item)
	return nil
}
func (s *recordingStore) MarkDeploying(_ context.Context, item workloadapi.Workload, _ uint64) error {
	s.record("mark-deploying", item)
	return nil
}
func (s *recordingStore) MarkRunning(_ context.Context, item workloadapi.Workload, _ string) error {
	s.record("mark-running", item)
	return nil
}
func (s *recordingStore) MarkStopped(_ context.Context, item workloadapi.Workload, _ uint64) error {
	s.record("mark-stopped", item)
	return nil
}
func (s *recordingStore) MarkStoppedWithoutLease(_ context.Context, item workloadapi.Workload) error {
	s.record("mark-stopped-without-lease", item)
	return nil
}

type staticDirectory []agentmanager.SchedulableProvider

func (d staticDirectory) ListSchedulableProviders(context.Context) ([]agentmanager.SchedulableProvider, error) {
	return d, nil
}

type successfulLeases struct{}

func (successfulLeases) EnsureLeaseCreated(context.Context, uint64, [32]byte, [32]byte, uint32) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}
func (successfulLeases) WaitLeaseActive(context.Context, uint64, [32]byte, [32]byte, uint32) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}
func (successfulLeases) EnsureLeaseCompleted(context.Context, uint64, [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, nil
}

type successfulDispatcher struct{}

func (successfulDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	return "container", nil
}
func (successfulDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// capturingDispatcher records the last DeployRequest it received so a
// test can assert on Limits without needing a real Agent.
type capturingDispatcher struct{ request *agentv1.DeployRequest }

func (d *capturingDispatcher) DeployAndConfirm(_ context.Context, _ agentmanager.RegisteredProvider, req *agentv1.DeployRequest) (string, error) {
	d.request = req
	return "container", nil
}
func (d *capturingDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

type reconcilingDispatcher struct{ calls []string }

func (d *reconcilingDispatcher) GetRunningWorkload(context.Context, agentmanager.RegisteredProvider, string) (bool, error) {
	d.calls = append(d.calls, "status")
	return true, nil
}
func (d *reconcilingDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	d.calls = append(d.calls, "deploy")
	return "persisted-container", nil
}
func (d *reconcilingDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

// stubOverlay is a no-op OverlayManager: worker.overlay only needs to be
// non-nil for the tests that exercise "is the WireGuard overlay configured
// for this deployment" (see SetOverlay's doc comment) -- none of them
// actually call Attach/Revoke.
type stubOverlay struct{}

func (stubOverlay) Attach(context.Context, string, string, string, time.Time) error { return nil }
func (stubOverlay) Revoke(context.Context, string) error                            { return nil }

// A busy refusal sent nothing: it is rescheduled without counting an attempt, and it
// fails the workload only once its overall wait limit has passed.
func TestBusyRefusalIsRescheduledWithoutCountingAnAttempt(t *testing.T) {
	busy := fmt.Errorf("submit: %w", blockchainbridge.ErrRegistrarBusy)
	item := workloadapi.Workload{WorkloadID: "w-1", AttemptCount: 9}

	store := &recordingStore{}
	worker := &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour}.withDefaults()}
	if err := worker.retry(context.Background(), item, "LEASE_NOT_FINALIZED", busy); !errors.Is(err, blockchainbridge.ErrRegistrarBusy) {
		t.Fatalf("busy retry returned %v, want the busy cause", err)
	}
	if store.action != "retry-busy" {
		t.Fatalf("busy refusal recorded %q, want retry-busy (no MarkFailed, no RetryLater)", store.action)
	}

	store = &recordingStore{busySince: time.Now().Add(-2 * time.Hour), busyWaiting: true}
	worker = &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour}.withDefaults()}
	if err := worker.retry(context.Background(), item, "LEASE_NOT_FINALIZED", busy); err == nil {
		t.Fatal("a wait past its limit returned nil")
	}
	if store.action != "mark-failed" {
		t.Fatalf("a wait past its limit recorded %q, want mark-failed", store.action)
	}
}

// CP22: the second clock starts at the first refusal and is not restarted by a download. A deployment
// that was refused 91 minutes ago fails, even while it downloads (no busy clock), and one refused 10
// minutes ago keeps waiting.
func TestAWaitPastItsWaitLimitFailsEvenWhileDownloading(t *testing.T) {
	busy := fmt.Errorf("pull: %w", ErrAgentPulling)
	item := workloadapi.Workload{WorkloadID: "w-2", AttemptCount: 0}

	store := &recordingStore{firstRefusal: time.Now().Add(-91 * time.Minute), refused: true}
	worker := &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour, WaitLimit: 90 * time.Minute}.withDefaults()}
	if err := worker.retry(context.Background(), item, "AGENT_PULLING", busy); err == nil {
		t.Fatal("a deployment past its wait limit returned nil")
	}
	if store.action != "mark-failed" {
		t.Fatalf("past the wait limit recorded %q, want mark-failed", store.action)
	}

	store = &recordingStore{firstRefusal: time.Now().Add(-10 * time.Minute), refused: true}
	worker = &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour, WaitLimit: 90 * time.Minute}.withDefaults()}
	_ = worker.retry(context.Background(), item, "AGENT_PULLING", busy)
	if store.action != "retry-busy" {
		t.Fatalf("within the wait limit recorded %q, want retry-busy", store.action)
	}
}

// CP23: a stop that meets a busy line is not failed at the wait limit, however old its first refusal is.
func TestAStopMeetingABusyLineIsNotFailedAtTheWaitLimit(t *testing.T) {
	busy := fmt.Errorf("pull: %w", ErrAgentBusy)
	item := workloadapi.Workload{WorkloadID: "w-3", State: "STOPPING"}

	store := &recordingStore{firstRefusal: time.Now().Add(-2 * time.Hour), refused: true}
	worker := &Worker{store: store, retryPolicy: RetryPolicy{MaxAttempts: 10, BaseBackoff: time.Second, MaxBackoff: time.Minute, BusyLimit: time.Hour, WaitLimit: 90 * time.Minute}.withDefaults()}
	_ = worker.retry(context.Background(), item, "AGENT_BUSY", busy)
	if store.action != "retry-busy" {
		t.Fatalf("a stop past the wait limit recorded %q, want retry-busy", store.action)
	}
}

// absentLease: the chain has no such lease in finalized storage.
type absentLease struct{ successfulLeases }

func (absentLease) EnsureLeaseCompleted(context.Context, uint64, [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{}, fmt.Errorf("lease 4294967301 does not exist in finalized storage: %w", blockchainbridge.ErrLeaseAbsent)
}
