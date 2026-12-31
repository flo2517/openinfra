package workloadapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/scheduler"
	"github.com/openinfra/network/internal/userauth"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	ErrNotFound = errors.New("workload not found")
	ErrConflict = errors.New("workload idempotency conflict")
	// ErrCapacityExceeded means the chosen provider's declared total
	// capacity is already fully claimed by other open workloads at the
	// moment of commit. Distinct from ErrConflict (an optimistic-lock or
	// idempotency mismatch) so callers can retry against a different
	// provider rather than treating it as a stale-read bug.
	ErrCapacityExceeded = errors.New("provider capacity exceeded")
	// ErrQuotaExceeded means the submitting owner already has as many
	// non-terminal workloads (REQUESTED through STOPPING) as the
	// operator's per-owner limit allows. It is checked and enforced inside
	// the same transaction that inserts the new row (see
	// PostgresRepository.CreateOrGet), so parallel submissions from one
	// owner cannot overshoot the limit. Terminal workloads (STOPPED,
	// COMPLETED, FAILED) do not count, so finishing, stopping or failing
	// one frees a slot.
	ErrQuotaExceeded = errors.New("workload quota exceeded")
	digestImage      = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?@sha256:[a-f0-9]{64}$`) // IP1: the image name is validated strictly.
	// ADR-033 §4: exactly 64 lowercase hex characters, matching
	// agent-executor's own `image::validate_sha256_hex` shape on the
	// Agent side of this same digest.
	vmImageDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type Workload struct {
	WorkloadID, RequestID, Image, State string
	// VmImageSha256 is set only for a VM workload
	// (Definition.Constraints.RequiresVm = true, ADR-033 §4/§9, issues
	// #166/#168): the pinned SHA-256 digest of the qcow2 blob at Image,
	// verified by the Agent before it is ever booted. Empty for an
	// ordinary container workload.
	VmImageSha256 string
	// OwnerID is the authenticated tenant this workload belongs to (see
	// internal/userauth). Empty for workloads created before migration
	// 000009 -- those are permanently unreachable through the
	// authenticated user API by design, not a bug; see that migration's
	// comment.
	OwnerID string
	// ProjectID is the Keystone-compatible project (ADR-031 §3,
	// internal/projects) this workload is scoped to, when it was created
	// through internal/openstackapi/nova. Empty for every workload created
	// through the gRPC ControlPlaneService or the dashboard's tenant-tier
	// submit path directly (neither sets WithProjectID on the context) --
	// the same "extended, not replaced" relationship ADR-031 §3 describes
	// between this column and OwnerID: a workload always has an OwnerID,
	// and additionally has a ProjectID only when created via the OpenStack
	// surface.
	ProjectID                                   string
	StopRequestID                               string
	RequestHash                                 [32]byte
	ResourceHash                                [32]byte
	Definition                                  []byte
	ProviderID, LeaseID, ContainerID, ErrorCode string
	// LeaseBlockHash is the finalized block hash observed the moment this
	// workload's lease was first confirmed on-chain, Created or Active (set once by
	// MarkLeased, carried forward unchanged by every later Mark* call) --
	// ADR-039 §5's ChainAnchor.BlockHash for every event_log entry this
	// workload produces from LEASED onward. Zero before a lease exists
	// (ADR-039 §5's honestly-named pre-lease gap).
	LeaseBlockHash       [32]byte
	CreatedAt, UpdatedAt time.Time
	WorkerID             string
	WorkerLeaseUntil     time.Time
	Version              int64
	AttemptCount         int
	// ReservedCPUMillicores/RAMMB/StorageGB/IngressMbps/EgressMbps are this
	// workload's claim on its eventual provider's declared total
	// capacity, fixed at creation time from validated
	// ResourceRequirements. See migrations 000008 and 000010.
	ReservedCPUMillicores                   int64
	ReservedRAMMB, ReservedStorageGB        int64
	ReservedIngressMbps, ReservedEgressMbps int64
}

// ProviderCapacity is the hard ceiling AssignLease checks reservations
// against -- not the provider's live "available" figure, which lives only
// in Redis (reconstructible, not authoritative for an atomic Postgres
// check; see AssignLease's doc comment in postgres.go for the reasoning).
// TotalCPUMillicores/TotalRAMMB/TotalStorageGB are the provider's declared
// total capacity verbatim -- stable hardware facts. TotalIngressMbps/
// TotalEgressMbps are also the declared total, *except* when the caller
// building this struct knows a WireGuard overlay is active for the
// workload's traffic: orchestrator.Worker.rankableCandidates then applies
// scheduler.WireGuardEffectiveMbps first, since the ledger otherwise
// admits reservations the overlay's own per-packet overhead can never
// actually deliver (issue #115). This is why the field is "the ceiling
// this transaction should enforce," not "the provider's declared total" --
// the two agree exactly when there's no overlay, and diverge by ~4% when
// there is. TotalIngressMbps/TotalEgressMbps are 0 for a provider that
// hasn't operator-configured a bandwidth capacity (see agent-core's
// AgentSettings doc comment) -- a workload with a nonzero bandwidth
// requirement simply cannot fit such a provider, the same as any other
// zero-capacity dimension.
type ProviderCapacity struct {
	TotalCPUMillicores                int64
	TotalRAMMB, TotalStorageGB        int64
	TotalIngressMbps, TotalEgressMbps int64
}

const (
	// minCPUMillicores is the Agent's own minimum, 0.01 core.
	minCPUMillicores = 10
	// maxCPUCores keeps the reservation, an integer column of millicores, far from its limit.
	maxCPUCores = 100_000
)

// CPUCoresToMillicores converts a validated ResourceCapability/
// ResourceRequirements CPU float (already checked positive, finite) into
// an integer millicore count, so the reservation ledger never depends on
// floating-point comparisons.
func CPUCoresToMillicores(cores float32) int64 {
	return int64(math.Round(float64(cores) * 1000))
}

// DefaultMaxActiveWorkloadsPerOwner is the per-owner ceiling on
// non-terminal workloads when the operator does not configure one. It
// matches the Control Plane's default for TENANT_MAX_ACTIVE_WORKLOADS.
const DefaultMaxActiveWorkloadsPerOwner = 16

type Repository interface {
	// CreateOrGet stores candidate unless it is an idempotent replay of an
	// existing request, and refuses with ErrQuotaExceeded when the owner
	// already holds maxActive non-terminal workloads. A replay never
	// consumes quota, so a retried submission succeeds even at the limit.
	CreateOrGet(ctx context.Context, candidate Workload, maxActive int) (Workload, error)
	// Get and RequestStop both take ownerID and enforce it as part of the
	// lookup itself (not a fetch-then-compare in the Service layer), so a
	// non-owner's request is indistinguishable in every way -- including
	// SQL-level row locking in RequestStop's implementation -- from the
	// workload simply not existing. See postgres.go.
	Get(ctx context.Context, workloadID, ownerID string) (Workload, error)
	RequestStop(ctx context.Context, workloadID, requestID, ownerID string, now time.Time) (Workload, error)
	// ReconcileFromAgent applies an ADR-028 §4 Agent-reported state
	// transition, but only if the row still matches every one of
	// providerID (an Agent may only ever reconcile its own workloads) and
	// fromStates (the transition's own precondition -- see
	// reconciliationTransition). A row that no longer matches (already
	// advanced past this transition by the worker, or reconciled by an
	// earlier entry in the same heartbeat) is a silent no-op, not an
	// error: reconciliation must be safe to apply against state that has
	// already moved on. Deliberately does not gate on worker_id/version
	// the way the worker's own Mark* methods do -- a heartbeat is not a
	// claimed-row operation, and must be able to apply even while a
	// worker currently holds an unrelated claim on the same row (the
	// state-match precondition alone is what keeps this safe: whichever
	// writer's precondition still holds when it commits, wins; the loser
	// simply no-ops and is retried, from fresh state, on the next
	// heartbeat or worker tick).
	ReconcileFromAgent(ctx context.Context, workloadID, providerID string, fromStates []string, toState, containerID, errorCode string) (applied bool, err error)
	// DeployingLease returns the lease of a workload that providerID owns and that
	// a RUNNING report may move, if any: DEPLOYING, or FAILED on its Agent's report
	// alone.
	DeployingLease(ctx context.Context, workloadID, providerID string) (leaseID uint64, found bool, err error)
}

// LeaseActiveChecker reports whether a lease is Active in finalized chain storage.
type LeaseActiveChecker interface {
	LeaseIsActive(ctx context.Context, leaseID uint64) (bool, error)
}

type Service struct {
	repository Repository
	now        func() time.Time
	// leaseActive is the chain check a RUNNING report must pass (ADR-045 Amendment 2).
	leaseActive LeaseActiveChecker
	// vmImageAllowlist is ADR-033 §7's operator-configured "narrow,
	// curated guest-image allowlist for the first slice": a VM
	// workload's image URL (already required to be https:// -- see
	// validateSubmission) must have one of these entries as a literal
	// prefix, or submission is rejected. Deliberately fails closed, not
	// open, when unset or empty: unlike a genuinely optional dependency
	// (there is none of that shape on this Service today), an empty
	// allowlist here must reject every VM workload rather than silently
	// accept an unvetted image -- matching agent-core's own
	// `max_vm_workloads` "0 means disabled, not unlimited" precedent
	// (ADR-033 §7) on the Agent side of this same ADR. Set via
	// SetVMImageAllowlist; cmd/controlplane/main.go populates it from an
	// operator-configured environment variable, matching this codebase's
	// existing envOrDefault convention for operator tunables.
	vmImageAllowlist []string
	gpuWorkloads     bool
	// maxActiveWorkloads is the per-owner ceiling on non-terminal workloads
	// enforced by SubmitWorkload (see ErrQuotaExceeded). It is never zero:
	// a configured value below 1 is rejected rather than read as "no
	// limit", so a misconfigured operator fails closed.
	maxActiveWorkloads int
	// overlayRequired: only the orchestrator, which attaches the overlay, may
	// move a workload to RUNNING. See RequireOverlay.
	overlayRequired bool
}

func NewService(repository Repository) *Service {
	return &Service{repository: repository, now: time.Now, maxActiveWorkloads: DefaultMaxActiveWorkloadsPerOwner}
}

// WithLeaseActiveChecker sets the chain check that a RUNNING report must pass.
// Without it, RUNNING reports are not applied.
func (s *Service) WithLeaseActiveChecker(checker LeaseActiveChecker) *Service {
	s.leaseActive = checker
	return s
}

// SetMaxActiveWorkloads sets the per-owner limit on non-terminal workloads.
// It rejects n < 1 instead of treating it as unlimited.
func (s *Service) SetMaxActiveWorkloads(n int) error {
	if n < 1 {
		return fmt.Errorf("max active workloads per owner must be at least 1, got %d", n)
	}
	s.maxActiveWorkloads = n
	return nil
}

// MaxGPUsPerWorkload mirrors the runtime's MaxGpusPerOffer (ADR-054 §3.4).
const MaxGPUsPerWorkload = 16

// EnableGPUWorkloads lifts ADR-054's GpuCount rejection. Call it only when
// the orchestrator schedules on-chain: nothing else places a GPU.
func (s *Service) EnableGPUWorkloads() { s.gpuWorkloads = true }

// RequireOverlay is called when workloads get a WireGuard overlay. A container
// that runs is then not enough for RUNNING (ADR-010), so an Agent's heartbeat no
// longer moves a workload there: the orchestrator does, once it is attached.
func (s *Service) RequireOverlay() { s.overlayRequired = true }

// SetVMImageAllowlist installs the operator-configured VM guest-image
// allowlist (ADR-033 §7). See the vmImageAllowlist field's doc comment for
// the fail-closed behavior when this is never called, or called with an
// empty slice: every VM workload submission is rejected either way, never
// silently accepted.
func (s *Service) SetVMImageAllowlist(prefixes []string) { s.vmImageAllowlist = prefixes }

func (s *Service) SubmitWorkload(ctx context.Context, request *controlplanev1.SubmitWorkloadRequest) (*controlplanev1.SubmitWorkloadResponse, error) {
	ownerID, err := requireOwner(ctx)
	if err != nil {
		return nil, err
	}
	// projectID is optional: only internal/openstackapi/nova's server-create
	// handler ever calls WithProjectID before reaching here (see that
	// function's doc comment); every other caller of SubmitWorkload
	// (gRPC ControlPlaneService, the dashboard's tenant-tier submit) leaves
	// it unset, producing the same ProjectID-less Workload row this method
	// has always created.
	projectID, _ := projectIDFromContext(ctx)
	definitionBytes, requestHash, err := s.validateSubmission(request)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := s.now().UTC()
	requirements := request.Definition.Requirements
	var ingressMbps, egressMbps int64
	if requirements.Bandwidth != nil {
		ingressMbps = int64(requirements.Bandwidth.IngressMbps)
		egressMbps = int64(requirements.Bandwidth.EgressMbps)
	}
	stored, err := s.repository.CreateOrGet(ctx, Workload{
		WorkloadID:            request.Definition.WorkloadId,
		RequestID:             request.RequestId,
		OwnerID:               ownerID,
		ProjectID:             projectID,
		RequestHash:           requestHash,
		Definition:            definitionBytes,
		Image:                 request.Image,
		VmImageSha256:         request.VmImageSha256,
		State:                 "REQUESTED",
		CreatedAt:             now,
		UpdatedAt:             now,
		ReservedCPUMillicores: CPUCoresToMillicores(requirements.Cpu),
		ReservedRAMMB:         requirements.RamMb,
		ReservedStorageGB:     requirements.StorageGb,
		ReservedIngressMbps:   ingressMbps,
		ReservedEgressMbps:    egressMbps,
	}, s.maxActiveWorkloads)
	if err != nil {
		return nil, repositoryError(err)
	}
	return &controlplanev1.SubmitWorkloadResponse{WorkloadId: stored.WorkloadID, State: stateToProto(stored.State), CreatedAt: timestamppb.New(stored.CreatedAt)}, nil
}

func (s *Service) GetWorkload(ctx context.Context, request *controlplanev1.GetWorkloadRequest) (*controlplanev1.GetWorkloadResponse, error) {
	ownerID, err := requireOwner(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if _, err := uuid.Parse(request.WorkloadId); err != nil {
		return nil, status.Error(codes.InvalidArgument, "workload_id must be a UUID")
	}
	stored, err := s.repository.Get(ctx, request.WorkloadId, ownerID)
	if err != nil {
		return nil, repositoryError(err)
	}
	return &controlplanev1.GetWorkloadResponse{WorkloadId: stored.WorkloadID, State: stateToProto(stored.State), ProviderId: stored.ProviderID, LeaseId: stored.LeaseID, ContainerId: stored.ContainerID, ErrorCode: stored.ErrorCode, CreatedAt: timestamppb.New(stored.CreatedAt), UpdatedAt: timestamppb.New(stored.UpdatedAt)}, nil
}

// ReconcileWorkloadStatus implements providerjoin.WorkloadReconciler
// (ADR-028 §4): for each workload the Agent reported this heartbeat,
// applies the transition reconciliationTransition selects for its
// phase -- a no-op for a phase not in that table (Provisioning/Starting/
// Unspecified: nothing for the Control Plane to act on yet). One entry
// failing does not abort the rest of the batch, matching this ADR's "one
// bad workload must not block reconciling every other one" pattern seen
// elsewhere (collect_workload_bandwidth, activeValidators); the first
// error encountered is still returned so the caller can log it.
func (s *Service) ReconcileWorkloadStatus(ctx context.Context, providerID string, statuses []*controlplanev1.WorkloadStatusSummary) error {
	var firstErr error
	for _, entry := range statuses {
		if entry == nil {
			continue
		}
		fromStates, toState, errorCode, ok := reconciliationTransition(entry.Phase)
		if !ok {
			continue
		}
		containerID := entry.ContainerId
		if containerID != "" && !ValidContainerID(containerID) {
			// An Agent chooses this text, and it would be stored and signed. The
			// end of a workload is still recorded, without it.
			if toState == "RUNNING" {
				if firstErr == nil {
					firstErr = errors.New("the Agent reported a container id of an invalid form")
				}
				continue
			}
			containerID = ""
		}
		if entry.Phase == controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED && entry.ContainerId == "" {
			// The deployment was cut before it created anything, by an error or by
			// a restart of the Agent. The orchestrator is still trying, up to its
			// own limit, and the Agent accepts the next try.
			fromStates = []string{"RUNNING"}
		}
		if toState == "RUNNING" && s.overlayRequired {
			// One that runs again goes back to the orchestrator, which attaches
			// the overlay before RUNNING.
			fromStates, toState = []string{"FAILED"}, "DEPLOYING"
		}
		if toState == "RUNNING" || toState == "DEPLOYING" {
			// A container running is not yet a lease being active. The workload stays
			// DEPLOYING until finalized storage shows the lease Active; the next
			// heartbeat looks again.
			confirmed, err := s.runningConfirmed(ctx, entry.WorkloadId, providerID)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if !confirmed {
				continue
			}
		}
		if _, err := s.repository.ReconcileFromAgent(ctx, entry.WorkloadId, providerID, fromStates, toState, containerID, errorCode); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// containerIDPattern is the form of a container id an Agent may report.
var containerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidContainerID reports whether an Agent's container id may be stored.
func ValidContainerID(id string) bool { return containerIDPattern.MatchString(id) }

// runningConfirmed reports whether a RUNNING report may be applied: the workload
// is DEPLOYING for this provider, or failed on its report alone, and its lease is
// Active in finalized storage.
// A missing chain check is an error, so a misconfigured Control Plane never
// reports RUNNING unchecked.
func (s *Service) runningConfirmed(ctx context.Context, workloadID, providerID string) (bool, error) {
	if s.leaseActive == nil {
		return false, errors.New("no chain check configured: RUNNING reports are not applied")
	}
	leaseID, found, err := s.repository.DeployingLease(ctx, workloadID, providerID)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	return s.leaseActive.LeaseIsActive(ctx, leaseID)
}

// reconciliationTransition is ADR-028 §4's conflict-resolution table: what
// the Control Plane's own WorkloadState should become when the Agent's
// heartbeat reports a given AgentWorkloadPhase, and from which of the
// Control Plane's own states that transition is accepted. Deliberately
// narrow -- only the transitions the ADR actually calls for, not a general
// mapping of every phase combination:
//
//   - DEPLOYING -> RUNNING: the Control Plane's own dispatch believed the
//     workload was still being deployed; the Agent's own heartbeat is now
//     the authoritative confirmation it is actually running (the same
//     meaning DeployAndConfirm's synchronous confirmation already carries,
//     just arriving asynchronously via heartbeat instead). Not applied when
//     workloads get an overlay (RequireOverlay).
//   - FAILED -> RUNNING: the Agent itself had reported the workload failed or
//     lost, and it runs again. Not when its stop was requested or its lease
//     given back, nor in the first minutes (runsAgainSQL). DEPLOYING instead
//     when workloads get an overlay.
//   - DEPLOYING or RUNNING -> FAILED: the Agent lost or failed the
//     container. An explicit, honest terminal state -- never silently
//     dropped -- mirroring agent-core's own WorkloadPhase::Lost handling.
//     A FAILED report without a container does not end a DEPLOYING workload:
//     nothing was created yet, and the orchestrator's retries decide.
//   - RUNNING, DEPLOYING, or STOPPING -> STOPPED: the Agent already
//     stopped the workload on its own (most commonly ADR-028 §3's local
//     lease-expiry enforcement while disconnected) before the Control
//     Plane's own STOPPING/StopAndConfirm flow got there -- this is the
//     "expired lease" conflict case: the Agent's local action is
//     authoritative, since it already actually happened.
//
// Every other phase (Provisioning, Starting, Unspecified) reports
// something the Control Plane's own coarser state machine has no matching
// action for yet -- reconciliation intentionally does nothing for those.
func reconciliationTransition(phase controlplanev1.AgentWorkloadPhase) (fromStates []string, toState, errorCode string, ok bool) {
	switch phase {
	case controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING:
		return []string{"DEPLOYING", "FAILED"}, "RUNNING", "", true
	case controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED:
		return []string{"DEPLOYING", "RUNNING"}, "FAILED", "AGENT_REPORTED_FAILED", true
	case controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_LOST:
		return []string{"DEPLOYING", "RUNNING"}, "FAILED", "AGENT_REPORTED_LOST", true
	case controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_STOPPED:
		return []string{"RUNNING", "DEPLOYING", "STOPPING"}, "STOPPED", "", true
	default:
		return nil, "", "", false
	}
}

func (s *Service) StopWorkload(ctx context.Context, request *controlplanev1.StopWorkloadRequest) (*controlplanev1.StopWorkloadResponse, error) {
	ownerID, err := requireOwner(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if _, err := uuid.Parse(request.RequestId); err != nil {
		return nil, status.Error(codes.InvalidArgument, "request_id must be a UUID")
	}
	if _, err := uuid.Parse(request.WorkloadId); err != nil {
		return nil, status.Error(codes.InvalidArgument, "workload_id must be a UUID")
	}
	stored, err := s.repository.RequestStop(ctx, request.WorkloadId, request.RequestId, ownerID, s.now().UTC())
	if err != nil {
		return nil, repositoryError(err)
	}
	return &controlplanev1.StopWorkloadResponse{
		WorkloadId: stored.WorkloadID,
		State:      stateToProto(stored.State),
		UpdatedAt:  timestamppb.New(stored.UpdatedAt),
	}, nil
}

// requireOwner reads the authenticated caller injected by
// userauth.NewUnaryInterceptor. Checking again here, rather than trusting
// the interceptor unconditionally, means a future wiring mistake (a new
// entry point that forgets the interceptor, a test that calls the Service
// directly) fails closed instead of silently operating without tenancy.
func requireOwner(ctx context.Context) (string, error) {
	ownerID, ok := userauth.UserIDFromContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "an authenticated caller is required")
	}
	return ownerID, nil
}

type projectIDContextKey struct{}

// WithProjectID attaches a Keystone-compatible project scope (ADR-031 §3)
// to ctx, for SubmitWorkload to record on the created Workload row --
// mirrors userauth.WithUserID's exact shape. Called only by
// internal/openstackapi/nova's server-create handler, alongside
// userauth.WithUserID(ctx, callerUserID): the two are independent (a
// caller always has a user ID; a project ID is only present when the
// request came in on a project-scoped token), matching how OwnerID and
// ProjectID coexist on Workload itself.
func WithProjectID(ctx context.Context, projectID string) context.Context {
	return context.WithValue(ctx, projectIDContextKey{}, projectID)
}

func projectIDFromContext(ctx context.Context) (string, bool) {
	projectID, ok := ctx.Value(projectIDContextKey{}).(string)
	return projectID, ok && projectID != ""
}

func (s *Service) validateSubmission(request *controlplanev1.SubmitWorkloadRequest) ([]byte, [32]byte, error) {
	if request == nil || request.Definition == nil {
		return nil, [32]byte{}, errors.New("definition is required")
	}
	if _, err := uuid.Parse(request.RequestId); err != nil {
		return nil, [32]byte{}, errors.New("request_id must be a UUID")
	}
	if _, err := uuid.Parse(request.Definition.WorkloadId); err != nil {
		return nil, [32]byte{}, errors.New("workload_id must be a UUID")
	}
	definition := request.Definition
	// ADR-033 §4/§9, issues #166/#168: a VM workload has no OCI registry
	// concept to pin a digest against -- `image` is instead an HTTPS URL
	// to a qcow2 blob, paired with the required vm_image_sha256 the Agent
	// verifies before ever booting it (mirroring issue #154/PR #155's
	// "never run before the artifact matches what was promised"
	// discipline for the container path). An ordinary container workload
	// is unaffected and keeps the existing OCI-digest requirement.
	if definition.GetConstraints().GetRequiresVm() {
		if !strings.HasPrefix(request.Image, "https://") {
			return nil, [32]byte{}, errors.New("a VM workload's image must be an https:// URL")
		}
		if !vmImageDigest.MatchString(request.VmImageSha256) {
			return nil, [32]byte{}, errors.New("vm_image_sha256 must be exactly 64 lowercase hex characters")
		}
		// ADR-033 §7: the guest-image allowlist, checked last among the
		// VM-specific checks so a malformed URL/digest still gets its own
		// more specific error rather than being folded into "not
		// allowlisted". Fails closed by construction: an empty or unset
		// vmImageAllowlist matches nothing (see imageMatchesAllowlist),
		// so a misconfigured or freshly-deployed Control Plane rejects
		// every VM workload rather than accepting an arbitrary
		// tenant-supplied image.
		if !imageMatchesAllowlist(request.Image, s.vmImageAllowlist) {
			return nil, [32]byte{}, errors.New("VM image is not in the operator-configured guest-image allowlist")
		}
	} else {
		if !digestImage.MatchString(request.Image) {
			return nil, [32]byte{}, errors.New("image must be an OCI reference pinned by a lowercase sha256 digest")
		}
		if request.VmImageSha256 != "" {
			return nil, [32]byte{}, errors.New("vm_image_sha256 must not be set for a container workload")
		}
	}
	if definition.Profile == sharedv1.WorkloadProfile_WORKLOAD_PROFILE_UNSPECIFIED {
		return nil, [32]byte{}, errors.New("workload profile is required")
	}
	if definition.Requirements == nil {
		return nil, [32]byte{}, errors.New("resource requirements are required")
	}
	requirements := definition.Requirements
	if requirements.Cpu <= 0 || math.IsNaN(float64(requirements.Cpu)) || math.IsInf(float64(requirements.Cpu), 0) {
		return nil, [32]byte{}, errors.New("CPU must be finite and positive")
	}
	// Checked before the conversion, which has no answer for a number this big. The smallest order is the Agent's.
	if requirements.Cpu > maxCPUCores {
		return nil, [32]byte{}, fmt.Errorf("CPU must be at most %d cores", maxCPUCores)
	}
	if CPUCoresToMillicores(requirements.Cpu) < minCPUMillicores {
		return nil, [32]byte{}, errors.New("CPU must be at least 0.01 core")
	}
	if requirements.RamMb <= 0 || requirements.StorageGb < 0 {
		return nil, [32]byte{}, errors.New("RAM must be positive and storage non-negative")
	}
	if requirements.GpuCount != 0 {
		switch {
		case !s.gpuWorkloads:
			return nil, [32]byte{}, errors.New("GPU workloads need on-chain scheduling, which this Control Plane has not enabled")
		case requirements.GpuCount < 0 || requirements.GpuCount > MaxGPUsPerWorkload:
			return nil, [32]byte{}, fmt.Errorf("gpu_count must be between 0 and %d", MaxGPUsPerWorkload)
		case definition.GetConstraints().GetRequiresVm():
			return nil, [32]byte{}, errors.New("GPUs are not available to VM workloads")
		case requirements.Bandwidth.GetIngressMbps() > 0 || requirements.Bandwidth.GetEgressMbps() > 0:
			return nil, [32]byte{}, errors.New("a GPU workload cannot also reserve bandwidth: bandwidth is scheduled off-chain and GPUs on-chain")
		}
	}
	if bandwidth := requirements.Bandwidth; bandwidth != nil {
		if bandwidth.IngressMbps < 0 || bandwidth.EgressMbps < 0 {
			return nil, [32]byte{}, errors.New("bandwidth ingress/egress must be non-negative")
		}
	}
	if constraints := definition.Constraints; constraints != nil {
		// 0 is no floor. A fraction would be read as 0, so it is refused, not ignored.
		if floor := constraints.MinReputation; floor != 0 && !(floor >= 1 && floor <= scheduler.DefaultMaxReputationScore) {
			return nil, [32]byte{}, fmt.Errorf("min_reputation must be 0 (no floor) or between 1 and %d", scheduler.DefaultMaxReputationScore)
		}
		if constraints.MaxPrice != 0 || constraints.MaxLatencyMs != 0 {
			return nil, [32]byte{}, errors.New("max_price and max_latency_ms are not enforced yet: leave them out")
		}
	}
	if definition.DurationSeconds <= 0 || definition.DurationSeconds > 30*24*60*60 {
		return nil, [32]byte{}, errors.New("duration_seconds must be between 1 and 2592000")
	}
	definitionBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(definition)
	if err != nil {
		return nil, [32]byte{}, errors.New("definition cannot be encoded")
	}
	hash := sha256.New()
	hash.Write([]byte("openinfra-workload-request-v1\x00"))
	hash.Write(definitionBytes)
	hash.Write([]byte{0})
	hash.Write([]byte(request.Image))
	hash.Write([]byte{0})
	hash.Write([]byte(request.VmImageSha256))
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return definitionBytes, result, nil
}

// imageMatchesAllowlist reports whether image has one of allowlist's
// entries as a literal prefix -- ADR-033 §7 names "host/path prefixes",
// not a full URL match, so a single allowlist entry like
// "https://cloud-images.ubuntu.com/" covers every object under that
// host/path without the operator enumerating each qcow2 file
// individually. An empty entry is ignored rather than treated as a
// prefix every string matches, so a stray blank element in an
// operator-supplied list (e.g. a trailing comma) can never accidentally
// allow every image. A nil or empty allowlist matches nothing at all,
// which is exactly the fail-closed behavior Service.vmImageAllowlist's
// doc comment requires -- there is no implicit wildcard here.
func imageMatchesAllowlist(image string, allowlist []string) bool {
	for _, prefix := range allowlist {
		if prefix != "" && strings.HasPrefix(image, prefix) {
			return true
		}
	}
	return false
}

func stateToProto(state string) controlplanev1.WorkloadState {
	values := map[string]controlplanev1.WorkloadState{"REQUESTED": controlplanev1.WorkloadState_WORKLOAD_STATE_REQUESTED, "SCHEDULING": controlplanev1.WorkloadState_WORKLOAD_STATE_SCHEDULING, "LEASE_PENDING": controlplanev1.WorkloadState_WORKLOAD_STATE_LEASE_PENDING, "LEASED": controlplanev1.WorkloadState_WORKLOAD_STATE_LEASED, "DEPLOYING": controlplanev1.WorkloadState_WORKLOAD_STATE_DEPLOYING, "RUNNING": controlplanev1.WorkloadState_WORKLOAD_STATE_RUNNING, "STOPPING": controlplanev1.WorkloadState_WORKLOAD_STATE_STOPPING, "STOPPED": controlplanev1.WorkloadState_WORKLOAD_STATE_STOPPED, "COMPLETED": controlplanev1.WorkloadState_WORKLOAD_STATE_COMPLETED, "FAILED": controlplanev1.WorkloadState_WORKLOAD_STATE_FAILED}
	return values[state]
}

func repositoryError(err error) error {
	if errors.Is(err, ErrNotFound) {
		return status.Error(codes.NotFound, err.Error())
	}
	if errors.Is(err, ErrConflict) {
		return status.Error(codes.AlreadyExists, err.Error())
	}
	if errors.Is(err, ErrQuotaExceeded) {
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	return status.Error(codes.Internal, "workload persistence failed")
}
