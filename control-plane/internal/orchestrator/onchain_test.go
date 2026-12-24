package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

// fakeOnChain is a pallet-scheduling stand-in: it records the requests it
// was given and answers with a scripted decision/error, the way the chain
// answers every relayer identically.
type fakeOnChain struct {
	enabled     bool
	enabledErr  error
	decision    blockchainbridge.ScheduledDecision
	scheduleErr error
	flagReads   int
	requests    []blockchainbridge.ScheduleRequest
}

func (f *fakeOnChain) OnChainSchedulingEnabled(context.Context) (bool, error) {
	f.flagReads++
	return f.enabled, f.enabledErr
}

func (f *fakeOnChain) ScheduleWorkload(_ context.Context, req blockchainbridge.ScheduleRequest) (blockchainbridge.ScheduledDecision, error) {
	f.requests = append(f.requests, req)
	return f.decision, f.scheduleErr
}

func chainAccount(b byte) [32]byte {
	var account [32]byte
	for i := range account {
		account[i] = b
	}
	return account
}

func providerIDOf(account [32]byte) string {
	digest := sha256.Sum256(account[:])
	return hex.EncodeToString(digest[:])
}

func schedulingItem(t *testing.T, definition *sharedv1.WorkloadDefinition) workloadapi.Workload {
	t.Helper()
	encoded, err := proto.Marshal(definition)
	if err != nil {
		t.Fatal(err)
	}
	return workloadapi.Workload{WorkloadID: "workload", State: "SCHEDULING", Definition: encoded, Image: "image@sha256:digest", Version: 7}
}

func basicDefinition() *sharedv1.WorkloadDefinition {
	return &sharedv1.WorkloadDefinition{
		Profile:         sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE,
		DurationSeconds: 60,
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1.5, RamMb: 256, StorageGb: 4},
	}
}

// goodLocalProvider is a provider the OFF-CHAIN ranker would happily pick.
func goodLocalProvider() agentmanager.SchedulableProvider {
	return agentmanager.SchedulableProvider{
		RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "local-best", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)},
		Capabilities:       &sharedv1.ResourceCapability{CpuAvailable: 16, CpuTotal: 16, RamAvailableMb: 65536, RamTotalMb: 65536, StorageAvailableGb: 1000, StorageTotalGb: 1000},
	}
}

func newOnChainWorker(store *recordingStore, chain *fakeOnChain, directory ...agentmanager.SchedulableProvider) *Worker {
	worker := NewWorker(store, staticDirectory(directory), successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.workerID = "worker-under-test"
	if chain != nil {
		worker.SetOnChainScheduler(chain)
	}
	return worker
}

// The chain's decision is executed verbatim: the provider and lease come
// from the finalized decision, and a locally better provider is irrelevant --
// the Control Plane has no say (issue #50: "a Control Plane that disagrees
// with ... a finalized scheduling decision cannot change the outcome").
func TestOnChainSchedulingExecutesTheFinalizedDecisionNotALocalRanking(t *testing.T) {
	chain := &fakeOnChain{enabled: true, decision: blockchainbridge.ScheduledDecision{LeaseID: 1<<32 + 5, Provider: chainAccount(0xB2)}}
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, chain, goodLocalProvider())

	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "assign-onchain-lease" {
		t.Fatalf("action = %q, want assign-onchain-lease (the off-chain ranker must not run)", store.action)
	}
	if store.onChain.providerID != providerIDOf(chainAccount(0xB2)) {
		t.Fatalf("provider = %q, want the chain-named provider %q", store.onChain.providerID, providerIDOf(chainAccount(0xB2)))
	}
	if store.onChain.providerID == "local-best" {
		t.Fatal("the locally better provider must not override the chain")
	}
	if store.onChain.leaseID != 1<<32+5 {
		t.Fatalf("lease id = %d, want the chain-assigned id", store.onChain.leaseID)
	}
	if store.mutated.Version != 7 || store.mutated.WorkerID != "worker-under-test" {
		t.Fatalf("the claim identity was not propagated: %+v", store.mutated)
	}
}

// The request the chain sees is the exact integer image of the definition,
// keyed by the same canonical hash the lease will carry.
func TestOnChainSchedulingBuildsTheIntegerRequestFromTheDefinition(t *testing.T) {
	definition := basicDefinition()
	definition.Constraints = &sharedv1.WorkloadConstraints{RequiredZone: "eu-west", MinReputation: 505, RequiresVm: true}
	chain := &fakeOnChain{enabled: true, decision: blockchainbridge.ScheduledDecision{LeaseID: 1 << 32, Provider: chainAccount(1)}}
	item := schedulingItem(t, definition)
	store := &recordingStore{item: item}
	worker := newOnChainWorker(store, chain)

	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(chain.requests) != 1 {
		t.Fatalf("expected exactly one chain request, got %d", len(chain.requests))
	}
	got := chain.requests[0]
	want := blockchainbridge.ScheduleRequest{
		WorkloadIDHash:   canonicalResourceHash(item.Definition, item.Image),
		Profile:          uint8(sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE),
		CPUMillicores:    1500,
		RAMMB:            256,
		StorageGB:        4,
		RequiredZone:     "eu-west",
		MinReputationBps: 5050, // 505 on rank.go's 0..1000 scale -> 505*10000/1000
		RequiresVM:       true,
		DurationBlocks:   20, // 60s over the 3s default block time
	}
	if got != want {
		t.Fatalf("request = %+v, want %+v", got, want)
	}
	if store.onChain.resourceHash != want.WorkloadIDHash {
		t.Fatal("the lease's resource hash must be the same canonical commitment the chain was asked about")
	}
}

// Rollback, Control-Plane side: with no on-chain scheduler configured the
// SCHEDULING step is byte-for-byte the off-chain ranker.
func TestWithoutTheControlPlaneFlagSchedulingStaysOffChain(t *testing.T) {
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, nil, goodLocalProvider())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "assign-lease" {
		t.Fatalf("action = %q, want assign-lease", store.action)
	}
}

// Rollback, chain side: the governed flag is read on every decision, and off
// means the proven path -- never a failure, and never a chain submission.
func TestWithTheChainFlagOffSchedulingFallsBackToTheRanker(t *testing.T) {
	chain := &fakeOnChain{enabled: false}
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, chain, goodLocalProvider())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "assign-lease" {
		t.Fatalf("action = %q, want assign-lease", store.action)
	}
	if chain.flagReads != 1 || len(chain.requests) != 0 {
		t.Fatalf("flag reads = %d, chain requests = %d: the flag must be read and nothing submitted", chain.flagReads, len(chain.requests))
	}
}

// The flag flipping between the read and the call is the same fallback.
func TestAFlagFlippedMidDecisionFallsBackToTheRanker(t *testing.T) {
	chain := &fakeOnChain{enabled: true, scheduleErr: blockchainbridge.ErrOnChainSchedulingDisabled}
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, chain, goodLocalProvider())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "assign-lease" {
		t.Fatalf("action = %q, want assign-lease", store.action)
	}
}

// An unreachable chain is retried (bounded), not worked around: placing
// off-chain behind the chain's back while its flag state is unknown is the
// silent split-brain the two-flag design exists to prevent.
func TestAnUnreadableChainFlagRetriesInsteadOfSchedulingOffChain(t *testing.T) {
	chain := &fakeOnChain{enabledErr: errors.New("rpc down")}
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, chain, goodLocalProvider())
	_ = worker.processOne(context.Background())
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry", store.action)
	}
}

// Capacity exhaustion (and any decision that never finalizes): nothing is
// recorded, the workload retries, and the bounded policy ends it as FAILED.
func TestAnUnfinalizedDecisionRetriesAndEndsFailedAtTheCap(t *testing.T) {
	chain := &fakeOnChain{enabled: true, scheduleErr: blockchainbridge.ErrScheduleNotFinalized}
	item := schedulingItem(t, basicDefinition())
	store := &recordingStore{item: item}
	worker := newOnChainWorker(store, chain, goodLocalProvider())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	_ = worker.processOne(context.Background())
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry", store.action)
	}

	item.AttemptCount = 2
	store = &recordingStore{item: item}
	worker = newOnChainWorker(store, chain, goodLocalProvider())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	_ = worker.processOne(context.Background())
	if store.action != "mark-failed" {
		t.Fatalf("action = %q, want mark-failed once MaxAttempts is reached", store.action)
	}
}

// A workload id already scheduled by a DIFFERENT consumer is never adopted.
func TestAWorkloadIDTakenByAnotherConsumerIsNeverAdopted(t *testing.T) {
	chain := &fakeOnChain{enabled: true, scheduleErr: blockchainbridge.ErrWorkloadIDTaken}
	store := &recordingStore{item: schedulingItem(t, basicDefinition())}
	worker := newOnChainWorker(store, chain)
	_ = worker.processOne(context.Background())
	if store.action != "retry" {
		t.Fatalf("action = %q, want retry (and never an assignment)", store.action)
	}
}

// What the runtime cannot express is scheduled off-chain, not silently
// stripped of its requirement.
func TestRequirementsTheRuntimeCannotExpressUseTheOffChainPath(t *testing.T) {
	bandwidth := basicDefinition()
	bandwidth.Requirements.Bandwidth = &sharedv1.Bandwidth{IngressMbps: 100}
	longZone := basicDefinition()
	longZone.Constraints = &sharedv1.WorkloadConstraints{RequiredZone: string(make([]byte, 65))}
	for name, definition := range map[string]*sharedv1.WorkloadDefinition{"bandwidth": bandwidth, "zone-too-long": longZone} {
		t.Run(name, func(t *testing.T) {
			chain := &fakeOnChain{enabled: true}
			store := &recordingStore{item: schedulingItem(t, definition)}
			worker := newOnChainWorker(store, chain, goodLocalProvider())
			_ = worker.processOne(context.Background())
			if len(chain.requests) != 0 {
				t.Fatal("an inexpressible workload must never be submitted to the chain")
			}
			// The off-chain ranker may or may not place it (the zone
			// filter excludes everything); what matters is that it did NOT
			// go on-chain.
			if store.action == "assign-onchain-lease" {
				t.Fatalf("action = %q", store.action)
			}
		})
	}
}

// Losing the claim mid-call surfaces the conflict (the next claimant replays
// the same idempotent decision).
func TestALostClaimDuringTheChainCallSurfacesTheConflict(t *testing.T) {
	chain := &fakeOnChain{enabled: true, decision: blockchainbridge.ScheduledDecision{LeaseID: 1 << 32, Provider: chainAccount(3)}}
	store := &conflictingStore{recordingStore: recordingStore{item: schedulingItem(t, basicDefinition())}}
	worker := NewWorker(store, staticDirectory{}, successfulLeases{}, successfulDispatcher{}, testRanker())
	worker.SetOnChainScheduler(chain)
	if err := worker.processOne(context.Background()); !errors.Is(err, workloadapi.ErrConflict) {
		t.Fatalf("err = %v, want ErrConflict", err)
	}
}

type conflictingStore struct{ recordingStore }

func (*conflictingStore) AssignOnChainLease(context.Context, workloadapi.Workload, string, uint64, [32]byte) error {
	return workloadapi.ErrConflict
}

// A provider that vanishes between the decision and the deployment: the
// chain-named provider is not in the live directory, so LEASE_PENDING
// retries, and the bounded policy ends the workload as FAILED instead of
// looping against a dead provider forever.
func TestAChainNamedProviderThatDisappearsEndsFailedNotLooping(t *testing.T) {
	item := workloadapi.Workload{
		WorkloadID: "workload", State: "LEASE_PENDING", ProviderID: providerIDOf(chainAccount(9)), LeaseID: "4294967301",
		Definition: schedulingItem(t, basicDefinition()).Definition, Image: "image@sha256:digest", Version: 3, AttemptCount: 9,
	}
	store := &recordingStore{item: item}
	worker := newOnChainWorker(store, &fakeOnChain{enabled: true}, goodLocalProvider())
	_ = worker.processOne(context.Background())
	if store.action != "mark-failed" {
		t.Fatalf("action = %q, want mark-failed", store.action)
	}
}

func TestMinReputationBpsKeepsRankGoTruncation(t *testing.T) {
	cases := []struct {
		in   float32
		want uint16
		ok   bool
	}{
		{0, 0, true},
		{-1, 0, true},
		{500, 5000, true},
		{505, 5050, true},
		{500.9, 5000, true}, // uint32(500.9) == 500, the same truncation rank.go applies
		{1000, 10000, true},
		{1000.5, 0, false},
	}
	for _, c := range cases {
		got, ok := minReputationBps(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("minReputationBps(%v) = (%d,%t), want (%d,%t)", c.in, got, ok, c.want, c.ok)
		}
	}
}

// ADR-054: the GPU count reaches the chain request.
func TestOnChainSchedulingAsksTheChainForGPUs(t *testing.T) {
	definition := basicDefinition()
	definition.Requirements.GpuCount = 2
	chain := &fakeOnChain{enabled: true, decision: blockchainbridge.ScheduledDecision{LeaseID: 1 << 32, Provider: chainAccount(1)}}
	worker := newOnChainWorker(&recordingStore{item: schedulingItem(t, definition)}, chain)
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(chain.requests) != 1 || chain.requests[0].GPUCount != 2 {
		t.Fatalf("requests = %+v", chain.requests)
	}
}

// ADR-054 §2: a GPU workload is never placed off-chain, even with a provider
// the ranker would take for CPU and RAM.
func TestAGPUWorkloadIsNeverPlacedOffChain(t *testing.T) {
	definition := basicDefinition()
	definition.Requirements.GpuCount = 1
	for name, chain := range map[string]*fakeOnChain{"no chain": nil, "flag off": {enabled: false}} {
		store := &recordingStore{item: schedulingItem(t, definition)}
		_ = newOnChainWorker(store, chain, goodLocalProvider()).processOne(context.Background())
		if store.action != "retry" {
			t.Fatalf("%s: action = %q, want retry", name, store.action)
		}
	}
}
