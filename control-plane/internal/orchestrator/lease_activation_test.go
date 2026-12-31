package orchestrator

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/workloadapi"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// ADR-045 Amendment 2: the Control Plane creates the lease, the Agent
// confirms its deploy and signs activate_lease, and only a FINALIZED Active
// lease lets the workload be reported RUNNING.

// activationLeases is a LeaseRegistrar double that models the provider's
// activation: the lease is Created until activate() flips it, the way the
// Agent's own activate_lease extrinsic does on chain. WaitLeaseActive reads
// that state (it does not poll forever: an unactivated lease surfaces as the
// error the real registrar returns when its bounded context runs out).
type activationLeases struct {
	mu          sync.Mutex
	events      *[]string
	active      bool
	terminal    bool
	createCalls int
	waitCalls   int
}

func (l *activationLeases) note(event string) {
	if l.events != nil {
		*l.events = append(*l.events, event)
	}
}

func (l *activationLeases) activate() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.active = true
}

func (l *activationLeases) EnsureLeaseCreated(_ context.Context, leaseID uint64, provider, resourceHash [32]byte, _ uint32) (blockchainbridge.FinalizedLease, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.createCalls++
	l.note("create-lease")
	return blockchainbridge.FinalizedLease{LeaseID: leaseID, Provider: provider, ResourceHash: resourceHash, State: 0}, nil
}

func (l *activationLeases) WaitLeaseActive(_ context.Context, leaseID uint64, provider, resourceHash [32]byte, _ uint32) (blockchainbridge.FinalizedLease, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waitCalls++
	l.note("wait-lease-active")
	if l.terminal {
		return blockchainbridge.FinalizedLease{}, blockchainbridge.ErrLeaseTerminalState
	}
	if !l.active {
		return blockchainbridge.FinalizedLease{}, context.DeadlineExceeded
	}
	return blockchainbridge.FinalizedLease{LeaseID: leaseID, Provider: provider, ResourceHash: resourceHash, State: 1}, nil
}

func (l *activationLeases) EnsureLeaseCompleted(_ context.Context, leaseID uint64, _ [32]byte) (blockchainbridge.FinalizedLease, error) {
	return blockchainbridge.FinalizedLease{LeaseID: leaseID, State: 2}, nil
}

// orderedDispatcher records when the Agent confirmation happens relative to
// the lease wait, and can activate the lease as the Agent would once its
// container runs.
type orderedDispatcher struct {
	events     *[]string
	leases     *activationLeases
	activateOn bool
	deployErr  error
}

func (d *orderedDispatcher) DeployAndConfirm(context.Context, agentmanager.RegisteredProvider, *agentv1.DeployRequest) (string, error) {
	if d.events != nil {
		*d.events = append(*d.events, "agent-deploy-confirmed")
	}
	if d.deployErr != nil {
		return "", d.deployErr
	}
	if d.activateOn {
		d.leases.activate()
	}
	return "container", nil
}
func (d *orderedDispatcher) StopAndConfirm(context.Context, agentmanager.RegisteredProvider, string, string) error {
	return nil
}

func deployingFixture(t *testing.T, attempts int) (workloadapi.Workload, agentmanager.SchedulableProvider) {
	t.Helper()
	definition, err := proto.Marshal(&sharedv1.WorkloadDefinition{
		DurationSeconds: 60,
		Requirements:    &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256},
	})
	if err != nil {
		t.Fatal(err)
	}
	provider := agentmanager.SchedulableProvider{RegisteredProvider: agentmanager.RegisteredProvider{ProviderID: "provider", AgentEndpoint: "https://agent:50052", Account: make([]byte, 32), PublicKey: make([]byte, 32)}}
	item := workloadapi.Workload{WorkloadID: "workload", State: "DEPLOYING", Definition: definition, Image: "image@sha256:digest", ProviderID: "provider", LeaseID: "42", Version: 4, AttemptCount: attempts}
	return item, provider
}

func TestLeasePendingCreatesTheLeaseAndNeverWaitsForActivation(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	item.State = "LEASE_PENDING"
	leases := &activationLeases{}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, successfulDispatcher{}, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-leased" {
		t.Fatalf("action = %q, want mark-leased (a Created lease is enough to move on)", store.action)
	}
	if leases.createCalls != 1 || leases.waitCalls != 0 {
		t.Fatalf("create calls = %d, wait calls = %d, want 1 and 0: the Control Plane only creates the lease", leases.createCalls, leases.waitCalls)
	}
}

func TestWorkloadIsRunningOnlyAfterTheLeaseIsObservedActive(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	var events []string
	leases := &activationLeases{events: &events}
	dispatcher := &orderedDispatcher{events: &events, leases: leases, activateOn: true}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-running" {
		t.Fatalf("action = %q, want mark-running once the lease is Active", store.action)
	}
	if len(events) != 2 || events[0] != "agent-deploy-confirmed" || events[1] != "wait-lease-active" {
		t.Fatalf("events = %v, want the Agent's confirmation first, then the wait for Active", events)
	}
}

func TestWorkloadIsNotRunningWhileTheLeaseStaysCreated(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{}
	dispatcher := &orderedDispatcher{leases: leases} // the Agent confirms but never activates
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	err := worker.processOne(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the wait's deadline error surfaced", err)
	}
	if store.action != "retry" || store.retryCode != "LEASE_NOT_ACTIVE" {
		t.Fatalf("action = %q code = %q, want a LEASE_NOT_ACTIVE retry and never mark-running", store.action, store.retryCode)
	}
	if !strings.Contains(err.Error(), "chain.chain_mode") {
		t.Fatalf("err = %q, want the message to name chain.chain_mode", err)
	}
}

func TestATerminalLeaseIsNotRunningEither(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{terminal: true}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, &orderedDispatcher{leases: leases}, testRanker())
	err := worker.processOne(context.Background())
	if !errors.Is(err, blockchainbridge.ErrLeaseTerminalState) {
		t.Fatalf("err = %v, want ErrLeaseTerminalState", err)
	}
	if store.action != "retry" || store.retryCode != "LEASE_NOT_ACTIVE" {
		t.Fatalf("action = %q code = %q, want a LEASE_NOT_ACTIVE retry", store.action, store.retryCode)
	}
}

func TestAgentDeployFailureNeverReachesTheLeaseWait(t *testing.T) {
	item, provider := deployingFixture(t, 0)
	leases := &activationLeases{}
	dispatcher := &orderedDispatcher{leases: leases, deployErr: errors.New("agent refused")}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, dispatcher, testRanker())
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("a failed deploy must surface an error")
	}
	if store.retryCode != "AGENT_DEPLOY_FAILED" || leases.waitCalls != 0 {
		t.Fatalf("code = %q wait calls = %d, want AGENT_DEPLOY_FAILED and no wait", store.retryCode, leases.waitCalls)
	}
}

// The retry cap (issue #138) is unchanged by the new error code: the last
// permitted attempt that still sees an unactivated lease ends FAILED.
func TestLeaseNotActiveRespectsTheRetryCap(t *testing.T) {
	item, provider := deployingFixture(t, 2)
	leases := &activationLeases{}
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, &orderedDispatcher{leases: leases}, testRanker())
	worker.SetRetryPolicy(RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	if err := worker.processOne(context.Background()); err == nil {
		t.Fatal("a never-activated lease must surface an error")
	}
	if store.action != "mark-failed" {
		t.Fatalf("action = %q, want mark-failed at the cap", store.action)
	}
}

// A retry after LEASE_NOT_ACTIVE recovers once the Agent has activated.
func TestLeaseNotActiveRetryRecoversOnceActivated(t *testing.T) {
	item, provider := deployingFixture(t, 1)
	leases := &activationLeases{}
	leases.activate()
	store := &recordingStore{item: item}
	worker := NewWorker(store, staticDirectory{provider}, leases, &orderedDispatcher{leases: leases}, testRanker())
	if err := worker.processOne(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.action != "mark-running" {
		t.Fatalf("action = %q, want mark-running", store.action)
	}
}

// LeaseIsActive: a stop past its retry cap is not exercised by the activation tests.
func (*activationLeases) LeaseIsActive(context.Context, uint64) (bool, error) { return true, nil }
