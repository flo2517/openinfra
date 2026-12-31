package workloadapi

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/userauth"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	testOwner      = "owner-1"
	otherTestOwner = "owner-2"
)

func ownerCtx() context.Context { return userauth.WithUserID(context.Background(), testOwner) }
func otherOwnerCtx() context.Context {
	return userauth.WithUserID(context.Background(), otherTestOwner)
}

type memoryRepository struct {
	byRequest map[string]Workload
	byID      map[string]Workload
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{byRequest: map[string]Workload{}, byID: map[string]Workload{}}
}
func (r *memoryRepository) CreateOrGet(_ context.Context, candidate Workload, maxActive int) (Workload, error) {
	if w, ok := r.byRequest[candidate.RequestID]; ok {
		if w.RequestHash != candidate.RequestHash || w.OwnerID != candidate.OwnerID {
			return Workload{}, ErrConflict
		}
		return w, nil
	}
	if _, ok := r.byID[candidate.WorkloadID]; ok {
		return Workload{}, ErrConflict
	}
	active := 0
	for _, w := range r.byRequest {
		if w.OwnerID == candidate.OwnerID && w.State != "STOPPED" && w.State != "COMPLETED" && w.State != "FAILED" {
			active++
		}
	}
	if active >= maxActive {
		return Workload{}, ErrQuotaExceeded
	}
	r.byRequest[candidate.RequestID] = candidate
	r.byID[candidate.WorkloadID] = candidate
	return candidate, nil
}
func (r *memoryRepository) Get(_ context.Context, id, ownerID string) (Workload, error) {
	w, ok := r.byID[id]
	if !ok || w.OwnerID != ownerID {
		return Workload{}, ErrNotFound
	}
	return w, nil
}
func (r *memoryRepository) RequestStop(_ context.Context, workloadID, requestID, ownerID string, now time.Time) (Workload, error) {
	w, ok := r.byID[workloadID]
	if !ok || w.OwnerID != ownerID {
		return Workload{}, ErrNotFound
	}
	if w.StopRequestID != "" && w.StopRequestID != requestID {
		return Workload{}, ErrConflict
	}
	if w.StopRequestID == "" {
		w.StopRequestID = requestID
		switch w.State {
		case "STOPPED", "COMPLETED", "FAILED":
		default:
			w.State = "STOPPING"
		}
		w.UpdatedAt = now
		r.byID[workloadID] = w
		r.byRequest[w.RequestID] = w
	}
	return w, nil
}

// ReconcileFromAgent mirrors PostgresRepository.ReconcileFromAgent's
// precondition semantics (providerID and current state must both match)
// closely enough for ReconcileWorkloadStatus's unit tests below --
// applied==false for a state/provider mismatch, not an error.
func (r *memoryRepository) ReconcileFromAgent(_ context.Context, workloadID, providerID string, fromStates []string, toState, containerID, errorCode string) (bool, error) {
	w, ok := r.byID[workloadID]
	if !ok || w.ProviderID != providerID {
		return false, nil
	}
	matched := false
	for _, state := range fromStates {
		if w.State == state && (state != "FAILED" || runsAgain(w)) {
			matched = true
			break
		}
	}
	if !matched {
		return false, nil
	}
	w.State = toState
	if containerID != "" {
		w.ContainerID = containerID
	}
	w.ErrorCode = errorCode
	r.byID[workloadID] = w
	r.byRequest[w.RequestID] = w
	return true, nil
}

func validRequest() *controlplanev1.SubmitWorkloadRequest {
	return &controlplanev1.SubmitWorkloadRequest{RequestId: uuid.NewString(), Image: "redis@sha256:987c376c727652f99625c7d205a1cba3cb2c53b92b0b62aade2bd48ee1593232", Definition: &sharedv1.WorkloadDefinition{WorkloadId: uuid.NewString(), Profile: sharedv1.WorkloadProfile_WORKLOAD_PROFILE_COMPUTE_INTENSIVE, Requirements: &sharedv1.ResourceRequirements{Cpu: 1, RamMb: 256}, DurationSeconds: 300}}
}

func TestSubmitIsDurableAndIdempotent(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.now = func() time.Time { return time.Unix(1700000000, 0) }
	request := validRequest()
	first, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != controlplanev1.WorkloadState_WORKLOAD_STATE_REQUESTED {
		t.Fatalf("state=%s", first.State)
	}
	second, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatal(err)
	}
	if second.WorkloadId != first.WorkloadId {
		t.Fatal("retry returned another workload")
	}
	request.Image = "redis@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err = service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("code=%s", status.Code(err))
	}
}

func TestSubmitRejectsUnpinnedImageAndInvalidResources(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	request.Image = "redis:latest"
	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s", status.Code(err))
	}
	request = validRequest()
	request.Definition.Requirements.Cpu = 0
	_, err = service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s", status.Code(err))
	}
}

// ADR-033 §4/§9, issues #166/#168: a VM workload's image is an https://
// qcow2 URL paired with a required vm_image_sha256, not an OCI digest --
// validateSubmission must accept exactly that shape and reject the
// ordinary OCI-digest one once requires_vm is set.
func TestSubmitAcceptsAVmWorkloadWithAnHttpsImageAndDigest(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.SetVMImageAllowlist([]string{"https://example.com/images/"})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	request.Image = "https://example.com/images/ubuntu-22.04.qcow2"
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	response, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatalf("expected a valid VM submission to succeed, got: %v", err)
	}
	if response.State != controlplanev1.WorkloadState_WORKLOAD_STATE_REQUESTED {
		t.Fatalf("state=%s", response.State)
	}
}

func TestSubmitRejectsAVmWorkloadWithoutAnHttpsUrl(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.SetVMImageAllowlist([]string{"https://example.com/images/"})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	// Still an OCI-digest reference, not an https:// URL -- must be
	// rejected for a VM workload even though it would have been accepted
	// for a container workload.
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument", status.Code(err))
	}
}

func TestSubmitRejectsAVmWorkloadWithAMalformedDigest(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.SetVMImageAllowlist([]string{"https://example.com/images/"})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	request.Image = "https://example.com/images/ubuntu-22.04.qcow2"
	request.VmImageSha256 = "not-a-valid-digest"
	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument", status.Code(err))
	}
}

// ADR-033 §7: the guest-image allowlist itself -- an allowed URL passes, a
// disallowed one is rejected with a clear message, and an unconfigured
// allowlist fails closed (rejects every VM workload, not just unlisted
// ones) rather than failing open.

func TestSubmitRejectsAVmImageNotCoveredByTheAllowlist(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.SetVMImageAllowlist([]string{"https://cloud-images.ubuntu.com/"})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	request.Image = "https://attacker.example.com/malicious.qcow2"
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument", status.Code(err))
	}
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected a clear allowlist error, got: %v", err)
	}
}

func TestSubmitRejectsEveryVmImageWhenTheAllowlistIsUnconfigured(t *testing.T) {
	// No SetVMImageAllowlist call at all -- the zero value must fail
	// closed (reject every VM workload), never fail open.
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	request.Image = "https://cloud-images.ubuntu.com/ubuntu-22.04.qcow2"
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument (unconfigured allowlist must fail closed)", status.Code(err))
	}
}

func TestSubmitRejectsEveryVmImageWhenTheAllowlistIsExplicitlyEmpty(t *testing.T) {
	// An explicitly-set-but-empty allowlist (e.g. VM_IMAGE_ALLOWLIST=""
	// or a misconfigured deploy) must behave identically to never having
	// called SetVMImageAllowlist at all.
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	service.SetVMImageAllowlist([]string{})
	request := validRequest()
	request.Definition.Constraints = &sharedv1.WorkloadConstraints{RequiresVm: true}
	request.Image = "https://cloud-images.ubuntu.com/ubuntu-22.04.qcow2"
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument (empty allowlist must fail closed)", status.Code(err))
	}
}

// TestVmImageAllowlistDoesNotAffectContainerWorkloadSubmission: an ordinary
// container workload (no requires_vm, no VmImageSha256) must succeed
// regardless of whether a VM allowlist is configured at all -- the
// allowlist check only ever runs on the requires_vm branch of
// validateSubmission.
func TestVmImageAllowlistDoesNotAffectContainerWorkloadSubmission(t *testing.T) {
	for _, allowlist := range [][]string{nil, {}, {"https://cloud-images.ubuntu.com/"}} {
		service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
		service.SetVMImageAllowlist(allowlist)
		request := validRequest()

		response, err := service.SubmitWorkload(ownerCtx(), request)
		if err != nil {
			t.Fatalf("allowlist=%v: expected an ordinary container submission to succeed, got: %v", allowlist, err)
		}
		if response.State != controlplanev1.WorkloadState_WORKLOAD_STATE_REQUESTED {
			t.Fatalf("allowlist=%v: state=%s", allowlist, response.State)
		}
	}
}

func TestImageMatchesAllowlist(t *testing.T) {
	cases := []struct {
		name      string
		image     string
		allowlist []string
		want      bool
	}{
		{"nil allowlist matches nothing", "https://cloud-images.ubuntu.com/x.qcow2", nil, false},
		{"empty allowlist matches nothing", "https://cloud-images.ubuntu.com/x.qcow2", []string{}, false},
		{"matching prefix", "https://cloud-images.ubuntu.com/x.qcow2", []string{"https://cloud-images.ubuntu.com/"}, true},
		{"non-matching host", "https://attacker.example.com/x.qcow2", []string{"https://cloud-images.ubuntu.com/"}, false},
		{"one of several prefixes matches", "https://cloud.debian.org/images/cloud/x.qcow2", []string{"https://cloud-images.ubuntu.com/", "https://cloud.debian.org/images/cloud/"}, true},
		{"an empty allowlist entry is never a wildcard", "https://anything-at-all/x.qcow2", []string{""}, false},
		{"prefix match is case-sensitive", "https://Cloud-Images.ubuntu.com/x.qcow2", []string{"https://cloud-images.ubuntu.com/"}, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := imageMatchesAllowlist(testCase.image, testCase.allowlist)
			if got != testCase.want {
				t.Fatalf("imageMatchesAllowlist(%q, %v) = %v, want %v", testCase.image, testCase.allowlist, got, testCase.want)
			}
		})
	}
}

func TestSubmitRejectsAContainerWorkloadThatSetsVmImageSha256(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	request.VmImageSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, err := service.SubmitWorkload(ownerCtx(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s, want InvalidArgument", status.Code(err))
	}
}

func TestSubmitWorkloadDeniesCrossTenantRequestIDReuse(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	if _, err := service.SubmitWorkload(ownerCtx(), request); err != nil {
		t.Fatal(err)
	}
	// A different tenant reusing the same request_id (observed, guessed,
	// or coincidental) must never be handed back the first tenant's
	// workload as if it were their own idempotent replay.
	_, err := service.SubmitWorkload(otherOwnerCtx(), request)
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("code=%s, want AlreadyExists", status.Code(err))
	}
}

func TestSubmitRejectsAnUnauthenticatedCaller(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	_, err := service.SubmitWorkload(context.Background(), validRequest())
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code=%s, want Unauthenticated", status.Code(err))
	}
}

func TestGetDoesNotInventRuntimeState(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	_, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.GetWorkload(ownerCtx(), &controlplanev1.GetWorkloadRequest{WorkloadId: request.Definition.WorkloadId})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != controlplanev1.WorkloadState_WORKLOAD_STATE_REQUESTED || got.ProviderId != "" || got.LeaseId != "" || got.ContainerId != "" {
		t.Fatalf("unexpected state: %+v", got)
	}
}

func TestGetWorkloadDeniesACrossTenantRead(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	request := validRequest()
	if _, err := service.SubmitWorkload(ownerCtx(), request); err != nil {
		t.Fatal(err)
	}
	_, err := service.GetWorkload(otherOwnerCtx(), &controlplanev1.GetWorkloadRequest{WorkloadId: request.Definition.WorkloadId})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("code=%s, want NotFound (a non-owner must see the same response as a nonexistent workload)", status.Code(err))
	}
}

func TestGetWorkloadRejectsAnUnauthenticatedCaller(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	_, err := service.GetWorkload(context.Background(), &controlplanev1.GetWorkloadRequest{WorkloadId: uuid.NewString()})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code=%s, want Unauthenticated", status.Code(err))
	}
}

func TestStopWorkloadIsPersistentAndIdempotent(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	stopTime := time.Unix(1700000300, 0).UTC()
	service.now = func() time.Time { return stopTime }
	submit := validRequest()
	if _, err := service.SubmitWorkload(ownerCtx(), submit); err != nil {
		t.Fatal(err)
	}
	stop := &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: submit.Definition.WorkloadId}
	first, err := service.StopWorkload(ownerCtx(), stop)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != controlplanev1.WorkloadState_WORKLOAD_STATE_STOPPING || !first.UpdatedAt.AsTime().Equal(stopTime) {
		t.Fatalf("unexpected stop response: %+v", first)
	}
	second, err := service.StopWorkload(ownerCtx(), stop)
	if err != nil {
		t.Fatal(err)
	}
	if second.State != first.State || !second.UpdatedAt.AsTime().Equal(stopTime) {
		t.Fatalf("retry changed response: %+v", second)
	}

	_, err = service.StopWorkload(ownerCtx(), &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: stop.WorkloadId})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("conflicting stop code=%s", status.Code(err))
	}
}

// --- ADR-028 §4: ReconcileWorkloadStatus / reconciliationTransition ---

func seedWorkload(t *testing.T, repository *memoryRepository, workloadID, providerID, state string) {
	t.Helper()
	repository.byID[workloadID] = Workload{
		WorkloadID: workloadID,
		RequestID:  uuid.NewString(),
		OwnerID:    testOwner,
		ProviderID: providerID,
		State:      state,
	}
}

// TestReconcileWorkloadStatusAdvancesDeployingToRunning is the
// straightforward, non-conflicting case: the Control Plane's own dispatch
// believed DEPLOYING, the Agent's heartbeat confirms RUNNING.
func TestReconcileWorkloadStatusAdvancesDeployingToRunning(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")
	// A DEPLOYING workload always holds its lease; RUNNING needs that lease Active.
	seeded := repository.byID[workloadID]
	seeded.LeaseID = "42"
	repository.byID[workloadID] = seeded

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	stored := repository.byID[workloadID]
	if stored.State != "RUNNING" || stored.ContainerID != "container-1" {
		t.Fatalf("stored = %+v, want RUNNING with container-1", stored)
	}
}

// ADR-010: RUNNING is never persisted before the overlay is attached, and an
// Agent only knows that the container runs.
func TestReconcileLeavesRunningToTheOrchestratorWithAnOverlay(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(&scriptedLeaseChecker{active: true})
	service.RequireOverlay()
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")
	seeded := repository.byID[workloadID]
	seeded.LeaseID = "42"
	repository.byID[workloadID] = seeded

	for _, step := range []struct {
		phase controlplanev1.AgentWorkloadPhase
		want  string
	}{
		{controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, "DEPLOYING"},
		{controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED, "FAILED"},
	} {
		if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
			{WorkloadId: workloadID, Phase: step.phase, ContainerId: "container-1"},
		}); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if got := repository.byID[workloadID].State; got != step.want {
			t.Fatalf("Agent reports %s: state = %s, want %s", step.phase, got, step.want)
		}
	}
}

// An Agent killed while it starts a workload reports it failed, with no
// container, as soon as it is back (suite 20). The orchestrator's next try would
// succeed, so the report must not end the workload. A container that failed does.
func TestReconcileLeavesADeploymentWithoutAContainerToTheOrchestrator(t *testing.T) {
	failed := controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED
	for _, tc := range []struct {
		name, state, container, want string
	}{
		{"nothing was created", "DEPLOYING", "", "DEPLOYING"},
		{"its container failed", "DEPLOYING", "container-1", "FAILED"},
		{"it was running", "RUNNING", "", "FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repository := newMemoryRepository()
			service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
			workloadID := uuid.NewString()
			seedWorkload(t, repository, workloadID, "provider-1", tc.state)

			if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
				{WorkloadId: workloadID, Phase: failed, ContainerId: tc.container},
			}); err != nil {
				t.Fatal(err)
			}
			if got := repository.byID[workloadID].State; got != tc.want {
				t.Fatalf("state = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestReconcileWorkloadStatusConflictHandling is the acceptance
// criterion's "conflict handling" case, verified against ADR-028 §4's own
// specified resolution (agent-reported state wins, since it already
// actually happened): the Control Plane believes RUNNING, but the Agent's
// heartbeat reports the container Lost -- the Control Plane's view must
// be corrected to FAILED, with an explicit error_code recording why.
func TestReconcileWorkloadStatusConflictHandling(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "RUNNING")

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_LOST},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	stored := repository.byID[workloadID]
	if stored.State != "FAILED" {
		t.Fatalf("state = %s, want FAILED", stored.State)
	}
	if stored.ErrorCode != "AGENT_REPORTED_LOST" {
		t.Fatalf("error_code = %s, want AGENT_REPORTED_LOST", stored.ErrorCode)
	}
}

// TestReconcileWorkloadStatusExpiredLease is the acceptance criterion's
// "expired lease" case from the Control-Plane side: the Agent already
// stopped the workload locally (ADR-028 §3's lease-expiry enforcement,
// most likely while disconnected) before the Control Plane's own
// STOPPING/StopAndConfirm flow got there -- reconciliation must catch the
// Control Plane's view up to STOPPED rather than leaving it stuck at
// RUNNING forever.
func TestReconcileWorkloadStatusExpiredLease(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "RUNNING")

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_STOPPED},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if stored := repository.byID[workloadID]; stored.State != "STOPPED" {
		t.Fatalf("state = %s, want STOPPED", stored.State)
	}
}

// TestReconcileWorkloadStatusDuplicateReportIsANoOp is the acceptance
// criterion's "duplicate command" case applied to reconciliation itself:
// replaying the exact same workload_status entry (e.g. the same heartbeat
// redelivered, or two consecutive heartbeats both reporting RUNNING)
// must not double-apply or error the second time -- the row has already
// moved past the DEPLOYING precondition, so the second call is a
// documented no-op.
func TestReconcileWorkloadStatusDuplicateReportIsANoOp(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")
	// A DEPLOYING workload always holds its lease; RUNNING needs that lease Active.
	seeded := repository.byID[workloadID]
	seeded.LeaseID = "42"
	repository.byID[workloadID] = seeded
	entry := []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	}

	if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", entry); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", entry); err != nil {
		t.Fatalf("duplicate reconcile must not error: %v", err)
	}
	stored := repository.byID[workloadID]
	if stored.State != "RUNNING" || stored.ContainerID != "container-1" {
		t.Fatalf("stored = %+v, want unchanged RUNNING with container-1", stored)
	}
}

// TestReconcileWorkloadStatusIgnoresAnotherProvidersWorkload is a safety
// property, not named directly by the acceptance criteria but implied by
// them: an Agent's heartbeat must never be able to reconcile a workload
// belonging to a different provider, even if it happens to guess a valid
// workload_id.
func TestReconcileWorkloadStatusIgnoresAnotherProvidersWorkload(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-2", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if stored := repository.byID[workloadID]; stored.State != "DEPLOYING" {
		t.Fatalf("state = %s, want unchanged DEPLOYING", stored.State)
	}
}

// TestReconcileWorkloadStatusIgnoresPhasesWithNoControlPlaneAction covers
// Provisioning/Starting/Unspecified -- reconciliationTransition
// deliberately has no entry for these, so ReconcileWorkloadStatus must
// leave the Control Plane's own state untouched.
func TestReconcileWorkloadStatusIgnoresPhasesWithNoControlPlaneAction(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	workloadID := uuid.NewString()
	seedWorkload(t, repository, workloadID, "provider-1", "DEPLOYING")

	err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: workloadID, Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_STARTING},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if stored := repository.byID[workloadID]; stored.State != "DEPLOYING" {
		t.Fatalf("state = %s, want unchanged DEPLOYING", stored.State)
	}
}

func TestStopWorkloadDeniesACrossTenantStop(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	submit := validRequest()
	if _, err := service.SubmitWorkload(ownerCtx(), submit); err != nil {
		t.Fatal(err)
	}
	stop := &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: submit.Definition.WorkloadId}
	_, err := service.StopWorkload(otherOwnerCtx(), stop)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("code=%s, want NotFound", status.Code(err))
	}
	// The denied attempt must not have mutated the workload -- the real
	// owner can still stop it afterward.
	if _, err := service.StopWorkload(ownerCtx(), stop); err != nil {
		t.Fatalf("owner's stop after a denied cross-tenant attempt: %v", err)
	}
}

func TestStopWorkloadRejectsAnUnauthenticatedCaller(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	_, err := service.StopWorkload(context.Background(), &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: uuid.NewString()})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code=%s, want Unauthenticated", status.Code(err))
	}
}

func TestStopWorkloadValidatesInputAndPreservesTerminalState(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
	_, err := service.StopWorkload(ownerCtx(), nil)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("nil request code=%s", status.Code(err))
	}
	_, err = service.StopWorkload(ownerCtx(), &controlplanev1.StopWorkloadRequest{RequestId: "invalid", WorkloadId: uuid.NewString()})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid request ID code=%s", status.Code(err))
	}
	_, err = service.StopWorkload(ownerCtx(), &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: uuid.NewString()})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("missing workload code=%s", status.Code(err))
	}

	submit := validRequest()
	if _, err = service.SubmitWorkload(ownerCtx(), submit); err != nil {
		t.Fatal(err)
	}
	w := repository.byID[submit.Definition.WorkloadId]
	w.State = "COMPLETED"
	repository.byID[w.WorkloadID] = w
	response, err := service.StopWorkload(ownerCtx(), &controlplanev1.StopWorkloadRequest{RequestId: uuid.NewString(), WorkloadId: w.WorkloadID})
	if err != nil {
		t.Fatal(err)
	}
	if response.State != controlplanev1.WorkloadState_WORKLOAD_STATE_COMPLETED {
		t.Fatalf("terminal state changed: %s", response.State)
	}
}

func TestSubmitRefusesTheWorkloadThatWouldExceedTheDefaultPerOwnerQuota(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	for i := 0; i < DefaultMaxActiveWorkloadsPerOwner; i++ {
		if _, err := service.SubmitWorkload(ownerCtx(), validRequest()); err != nil {
			t.Fatalf("submission %d within the quota: %v", i+1, err)
		}
	}
	_, err := service.SubmitWorkload(ownerCtx(), validRequest())
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("code=%s, want ResourceExhausted once the owner holds %d active workloads", status.Code(err), DefaultMaxActiveWorkloadsPerOwner)
	}
}

func TestSubmitQuotaIsConfigurableAndCountedPerOwner(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	if err := service.SetMaxActiveWorkloads(2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := service.SubmitWorkload(ownerCtx(), validRequest()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.SubmitWorkload(ownerCtx(), validRequest()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("owner at the configured limit: code=%s", status.Code(err))
	}
	// Another owner's quota is independent of this one.
	if _, err := service.SubmitWorkload(otherOwnerCtx(), validRequest()); err != nil {
		t.Fatalf("other owner should be unaffected: %v", err)
	}
}

func TestSubmitReplayAtTheQuotaLimitIsNotRefused(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	if err := service.SetMaxActiveWorkloads(1); err != nil {
		t.Fatal(err)
	}
	request := validRequest()
	first, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatal(err)
	}
	// The owner is now at the limit, but a retry of the same request is an
	// idempotent replay and must return the existing workload, not fail.
	replay, err := service.SubmitWorkload(ownerCtx(), request)
	if err != nil {
		t.Fatalf("replay at the limit refused: %v", err)
	}
	if replay.WorkloadId != first.WorkloadId {
		t.Fatal("replay returned another workload")
	}
}

func TestSetMaxActiveWorkloadsRejectsZeroAndNegativeValues(t *testing.T) {
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	for _, n := range []int{0, -1} {
		if err := service.SetMaxActiveWorkloads(n); err == nil {
			t.Fatalf("SetMaxActiveWorkloads(%d) accepted; a non-positive limit must fail closed, not mean unlimited", n)
		}
	}
}

// ADR-054: a GPU request is refused unless on-chain scheduling is wired.
func TestSubmitGPUWorkloadNeedsOnChainScheduling(t *testing.T) {
	request := validRequest()
	request.Definition.Requirements.GpuCount = 1
	service := NewService(newMemoryRepository()).WithLeaseActiveChecker(alwaysActive{})
	if _, err := service.SubmitWorkload(ownerCtx(), request); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code=%s", status.Code(err))
	}
	service.EnableGPUWorkloads()
	if _, err := service.SubmitWorkload(ownerCtx(), request); err != nil {
		t.Fatal(err)
	}
	for name, spoil := range map[string]func(*sharedv1.WorkloadDefinition){
		"negative":  func(d *sharedv1.WorkloadDefinition) { d.Requirements.GpuCount = -1 },
		"too many":  func(d *sharedv1.WorkloadDefinition) { d.Requirements.GpuCount = MaxGPUsPerWorkload + 1 },
		"bandwidth": func(d *sharedv1.WorkloadDefinition) { d.Requirements.Bandwidth = &sharedv1.Bandwidth{EgressMbps: 1} },
	} {
		bad := validRequest()
		bad.Definition.Requirements.GpuCount = 1
		spoil(bad.Definition)
		if _, err := service.SubmitWorkload(ownerCtx(), bad); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: code=%s", name, status.Code(err))
		}
	}
}

// runsAgain mirrors runsAgainSQL, without its delay.
func runsAgain(w Workload) bool {
	return w.State == "FAILED" && strings.HasPrefix(w.ErrorCode, "AGENT_REPORTED_") && w.StopRequestID == ""
}

// DeployingLease mirrors the Postgres lookup for the in-memory repository.
func (r *memoryRepository) DeployingLease(_ context.Context, workloadID, providerID string) (uint64, bool, error) {
	w, ok := r.byID[workloadID]
	if !ok || w.ProviderID != providerID || (w.State != "DEPLOYING" && !runsAgain(w)) || w.LeaseID == "" {
		return 0, false, nil
	}
	leaseID, err := strconv.ParseUint(w.LeaseID, 10, 64)
	if err != nil {
		return 0, false, err
	}
	return leaseID, true, nil
}

// alwaysActive is a chain check that reports every lease Active, for the tests
// that are not about the lease check itself.
type alwaysActive struct{}

func (alwaysActive) LeaseIsActive(context.Context, uint64) (bool, error) { return true, nil }

// A container id of an invalid form is never stored: a RUNNING report with one
// is refused, and the end of a workload is recorded without it.
func TestReconcileNeverStoresAContainerIDOfAnInvalidForm(t *testing.T) {
	for _, tc := range []struct {
		phase       controlplanev1.AgentWorkloadPhase
		from, want  string
		wantRefused bool
	}{
		{controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, "DEPLOYING", "DEPLOYING", true},
		{controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_STOPPED, "RUNNING", "STOPPED", false},
		{controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED, "DEPLOYING", "FAILED", false},
	} {
		repository := newMemoryRepository()
		service := NewService(repository).WithLeaseActiveChecker(alwaysActive{})
		workloadID := uuid.NewString()
		seedWorkload(t, repository, workloadID, "provider-1", tc.from)
		before := repository.byID[workloadID].ContainerID
		err := service.ReconcileWorkloadStatus(context.Background(), "provider-1", []*controlplanev1.WorkloadStatusSummary{
			{WorkloadId: workloadID, Phase: tc.phase, ContainerId: "<script>\n"},
		})
		if (err != nil) != tc.wantRefused {
			t.Fatalf("%s: err = %v, refused should be %v", tc.phase, err, tc.wantRefused)
		}
		got := repository.byID[workloadID]
		if got.State != tc.want || got.ContainerID != before {
			t.Fatalf("%s: state = %s container = %q, want %s and %q", tc.phase, got.State, got.ContainerID, tc.want, before)
		}
	}
}
