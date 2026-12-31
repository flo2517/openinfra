package metering

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"time"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// maxMeteringPeriodSeconds bounds one summary's claimed
// period_end-period_start (ADR-029 §6/§7's MaxMeteringPeriodSeconds).
// The Control Plane is the authoritative check -- agent-api's own
// MAX_METERING_PERIOD_SECONDS bounds what a compliant Agent produces,
// but this is the value that actually gates acceptance.
const maxMeteringPeriodSeconds = uint64(3600)

// maxMeteringClockSkew bounds how far period_end may sit from the
// Control Plane's own clock, in either direction -- the same symmetric
// window shape ReportHeartbeat's maxHeartbeatClockSkew already
// established for this codebase's other signed, timestamped evidence.
const maxMeteringClockSkew = 5 * time.Minute

// knownSchemaVersions is the set of metering_schema_version values this
// build understands how to price and store (ADR-029 §1/§7: an unknown
// version must never be silently reinterpreted).
var knownSchemaVersions = map[uint32]bool{1: true}

// Outcome classifies what RecordUsage did with a submission. Every
// non-Accepted/non-Duplicate outcome corresponds to a row written to
// metering_evidence_rejections -- "reject/quarantine, never silently
// drop" (issue #20's own acceptance criterion) applies to all of them.
type Outcome int

const (
	OutcomeAccepted Outcome = iota
	// OutcomeDuplicate: the identical (provider, workload, sequence,
	// evidence_hash) was already accepted. Idempotent no-op -- the
	// existing invoice line is returned, nothing new is billed. Not a
	// rejection: a retried, byte-identical resubmission (e.g. after a
	// dropped response) is expected traffic, not evidence of a problem.
	OutcomeDuplicate
	// OutcomeConflictingEvidence: the same (provider, workload,
	// sequence) was already accepted with a *different* evidence_hash.
	OutcomeConflictingEvidence
	// OutcomeOutOfOrder: sequence is not strictly greater than the last
	// accepted sequence for this (provider, workload) and does not
	// match an existing evidence row either -- a replay, a regressed
	// Agent restart, or an otherwise stale submission.
	OutcomeOutOfOrder
	OutcomeInvalidSignature
	OutcomeClockSkew
	OutcomeBoundsViolation
	OutcomeUnknownSchemaVersion
	OutcomeUnknownPriceVersion
	OutcomeChargeOverflow
	OutcomeUnknownProvider
	OutcomeUnknownWorkload
	OutcomeWorkloadProviderMismatch
	OutcomeLeaseMismatch
	// OutcomeTotalsDecreased: a total is below one already accepted for the
	// lease (ADR-029 Amendment 1).
	OutcomeTotalsDecreased
	// OutcomeUnchanged: the statement's totals equal the last accepted ones
	// and it is not a final statement. Nothing is stored, the sequence cursor
	// does not move, and it is not a rejection (MU4).
	OutcomeUnchanged
)

func (o Outcome) String() string {
	switch o {
	case OutcomeAccepted:
		return "accepted"
	case OutcomeDuplicate:
		return "duplicate"
	case OutcomeConflictingEvidence:
		return "conflicting_evidence"
	case OutcomeOutOfOrder:
		return "out_of_order"
	case OutcomeInvalidSignature:
		return "invalid_signature"
	case OutcomeClockSkew:
		return "clock_skew"
	case OutcomeBoundsViolation:
		return "bounds_violation"
	case OutcomeUnknownSchemaVersion:
		return "unknown_schema_version"
	case OutcomeUnknownPriceVersion:
		return "unknown_price_version"
	case OutcomeChargeOverflow:
		return "charge_overflow"
	case OutcomeUnknownProvider:
		return "unknown_provider"
	case OutcomeUnknownWorkload:
		return "unknown_workload"
	case OutcomeWorkloadProviderMismatch:
		return "workload_provider_mismatch"
	case OutcomeLeaseMismatch:
		return "lease_mismatch"
	case OutcomeTotalsDecreased:
		return "totals_decreased"
	case OutcomeUnchanged:
		return "unchanged"
	default:
		return "unknown"
	}
}

// Result is RecordUsage's return value. EvidenceID/InvoiceLineID are
// only populated for OutcomeAccepted and OutcomeDuplicate.
type Result struct {
	Outcome       Outcome
	EvidenceID    string
	InvoiceLineID string
	TotalAmount   uint64
	// Behind is set with OutcomeClockSkew when the statement covers a full
	// period that is too old: the Agent has later periods to hand over.
	Behind bool
}

// WorkloadRef is the subset of a workloads row RecordUsage needs to
// cross-check a submission against, independent of what the submission
// itself claims.
type WorkloadRef struct {
	ProviderID string
	LeaseID    int64
	ConsumerID *string
	// CreatedAt is when the workload was created. The Agent's counters start
	// once it runs, so a workload created after an epoch has no usage before it.
	CreatedAt time.Time
	// Reservation is what the workload reserved on its provider, which limits
	// what it can be billed.
	Reservation Reservation
	// Runs is when the workload ran; empty counts it from its creation.
	Runs []Run
	// StopRequestedAt is when its customer asked for it to stop, zero when
	// they have not.
	StopRequestedAt time.Time
}

// billingBound limits the billing of a statement received at received.
func (w WorkloadRef) billingBound(received time.Time) BillingBound {
	until := received
	if stop := w.StopRequestedAt.Add(stopMargin); !w.StopRequestedAt.IsZero() && stop.Before(until) {
		until = stop
	}
	runs := w.Runs
	if runs == nil {
		// No lifecycle record was read at all: the row is all there is.
		runs = []Run{{From: w.CreatedAt}}
	}
	bound := BillingBound{Reservation: w.Reservation}
	for _, run := range runs {
		if run.To.IsZero() || run.To.After(until) {
			run.To = until
		}
		if run.To.After(run.From) {
			bound.Runs = append(bound.Runs, run)
		}
	}
	return bound
}

// Baseline says where the counters a statement adds start (see AcceptRequest's
// Price). PreviousAcceptedAt is the time the Control Plane accepted the last
// accepted statement of this lease and workload, nil when there is none. It is
// never the provider's own period end (MU7). WorkloadCreatedAt bounds the usage
// before the first accepted statement.
type Baseline struct {
	PreviousAcceptedAt *time.Time
	WorkloadCreatedAt  time.Time
}

var ErrProviderNotFound = errors.New("metering: provider not found")
var ErrWorkloadNotFound = errors.New("metering: workload not found")

// Repository is everything RecordUsage needs from durable storage.
// AcceptEvidence is the single transactional gate: it must atomically
// check-and-advance the per-(provider,workload) sequence cursor and
// insert the evidence/invoice rows (or classify why it could not),
// under a lock that prevents two concurrent submissions for the same
// workload from both observing "not yet seen" (metering_cursors' row
// lock in the Postgres implementation).
type Repository interface {
	ProviderPublicKey(ctx context.Context, providerID string) (ed25519.PublicKey, error)
	// ProviderCompositeKey returns the provider's registered ADR-050
	// composite public key, or nil when it has none (a legacy provider).
	ProviderCompositeKey(ctx context.Context, providerID string) ([]byte, error)
	Workload(ctx context.Context, workloadID string) (WorkloadRef, error)
	AcceptEvidence(ctx context.Context, request AcceptRequest) (Result, error)
	RecordRejection(ctx context.Context, rejection Rejection) error
	// InsertDispute, GetDispute, ListDisputesForInvoiceLine back
	// Service's RaiseDispute/ListDisputes -- see those methods' doc
	// comments for what this PR does and does not implement.
	InsertDispute(ctx context.Context, dispute Dispute) (Dispute, error)
	GetDispute(ctx context.Context, disputeID string) (Dispute, error)
	ResolveDispute(ctx context.Context, disputeID string, outcome DisputeStatus, actorID string, record ResolutionRecorder) (Dispute, error)
	ListDisputesForInvoiceLine(ctx context.Context, invoiceLineID string) ([]Dispute, error)
	InvoiceLineExists(ctx context.Context, invoiceLineID string) (bool, error)
}

// AcceptRequest is a fully validated submission, ready for the
// repository's atomic accept-or-classify step.
type AcceptRequest struct {
	ProviderID    string
	WorkloadID    string
	LeaseID       int64
	ConsumerID    *string
	Sequence      uint64
	PeriodStart   time.Time
	PeriodEnd     time.Time
	SchemaVersion uint32
	// Totals are the signed figures. The repository bills what they add to
	// the lease's highest accepted ones, under its own lock.
	Totals Usage
	// Bound limits what is billed. Nil sets no limit.
	Bound *BillingBound
	// FinalStatement is the signed closing-statement flag (ADR-029
	// Amendment 1); it decides the settlement kind.
	FinalStatement bool
	Signature      []byte
	// CompositeSignature is the VERIFIED ADR-050 composite signature, nil
	// when the Agent sent none or the provider has no registered composite
	// key to verify it against.
	CompositeSignature []byte
	EvidenceHash       [32]byte
	PriceVersion       uint32
	// WorkloadCreatedAt is the workload's creation time, passed to Price through
	// its Baseline.
	WorkloadCreatedAt time.Time
	// AcceptedAt is the server's time when the statement was received. It is
	// what the next statement's baseline is taken from (MU7): the provider's
	// signed period end never sets a baseline.
	AcceptedAt time.Time
	// Price is the charge for what a statement adds. The repository passes the
	// Baseline it read under the cursor lock, so the price gate can tell whether
	// the counters being charged start inside the epoch.
	Price func(added Usage, baseline Baseline) (Charge, error)
}

// Rejection is one quarantined/refused submission, written to
// metering_evidence_rejections for later inspection -- never silently
// dropped.
type Rejection struct {
	ProviderID   string
	WorkloadID   *string
	Sequence     *uint64
	Reason       string
	Detail       string
	EvidenceHash *[32]byte
}

type Service struct {
	repository Repository
	now        func() time.Time
	// epoch gates billing (ADR-078): the zero value is unset, so an
	// unconfigured service records evidence but charges nothing.
	epoch Epoch
	// epochStore, when set, is read for each statement, so that a date accepted
	// by another replica counts here too.
	epochStore EpochStore
	// genesisHash names the chain whose statements are accepted.
	genesisHash [32]byte
}

func NewService(repository Repository) *Service {
	return &Service{repository: repository, now: time.Now}
}

// WithEpoch sets the metering epoch that gates charging and returns the
// service for chaining. The default, unset epoch charges nothing.
func (s *Service) WithEpoch(epoch Epoch) *Service {
	s.epoch = epoch
	return s
}

// WithEpochStore makes the service read the accepted epoch for each statement:
// a replica that started before any date was accepted then prices from the date
// another one stored.
func (s *Service) WithEpochStore(store EpochStore) *Service {
	s.epochStore = store
	return s
}

// epochInForce is the accepted epoch when there is one, else the service's own.
func (s *Service) epochInForce(ctx context.Context) (Epoch, error) {
	epoch := s.epoch
	if s.epochStore == nil {
		return epoch, nil
	}
	stored, found, err := s.epochStore.StoredEpoch(ctx)
	if err != nil {
		return Epoch{}, fmt.Errorf("read the metering epoch: %w", err)
	}
	if found {
		epoch.Set, epoch.Start = true, stored
	}
	return epoch, nil
}

// WithGenesis sets the genesis block hash of the chain the leases are on: only
// statements signed for that chain are accepted (ADR-029 Amendment 3). Unset,
// the service takes only those of Agents that follow no chain.
func (s *Service) WithGenesis(genesisHash [32]byte) *Service {
	s.genesisHash = genesisHash
	return s
}

// RecordUsage verifies and accepts (or quarantines) one Agent-signed
// MeteringSummary. `providerID` is the caller's already-authenticated
// provider identity (e.g. from the same mTLS/registration trust the
// Agent connection was established under, mirroring how
// ReportHeartbeat trusts request.Payload.ProviderId only after a
// successful signature check against that provider's own known key) --
// RecordUsage still independently verifies the summary's signature
// against that specific provider's registered public key before
// accepting anything, exactly as ReportHeartbeat does.
func (s *Service) RecordUsage(ctx context.Context, providerID string, response *agentv1.GetUsageSummaryResponse) (Result, error) {
	return s.recordUsage(ctx, providerID, response, false)
}

// recordUsage is RecordUsage for the collector, which says when it is still
// working through an Agent's backlog: the first late statement of a catch-up
// writes the rejection row, and the following ones write none.
func (s *Service) recordUsage(ctx context.Context, providerID string, response *agentv1.GetUsageSummaryResponse, catchingUp bool) (Result, error) {
	if response == nil || response.Summary == nil {
		return s.reject(ctx, providerID, nil, 0, OutcomeBoundsViolation, "missing summary")
	}
	summary := response.Summary

	if err := validateBounds(summary); err != nil {
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeBoundsViolation, err.Error())
	}
	if !knownSchemaVersions[summary.MeteringSchemaVersion] {
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeUnknownSchemaVersion,
			fmt.Sprintf("schema version %d is not recognized", summary.MeteringSchemaVersion))
	}

	now := s.now().UTC()
	periodEnd := time.Unix(int64(summary.PeriodEnd), 0).UTC()
	late := periodEnd.Before(now.Add(-maxMeteringClockSkew))
	if late || periodEnd.After(now.Add(maxMeteringClockSkew)) {
		// An Agent cuts a period at the maximum length only when it is behind.
		// A shorter one that is late comes from a clock that is wrong, which
		// reading again does not mend.
		behind := late && summary.PeriodEnd-summary.PeriodStart == maxMeteringPeriodSeconds
		if behind && catchingUp {
			return Result{Outcome: OutcomeClockSkew, Behind: true}, nil
		}
		result, err := s.reject(ctx, providerID, summary, summary.Sequence, OutcomeClockSkew,
			fmt.Sprintf("period_end %s is outside the allowed clock skew of server time %s", periodEnd, now))
		result.Behind = behind
		return result, err
	}

	publicKey, err := s.repository.ProviderPublicKey(ctx, providerID)
	if err != nil {
		if errors.Is(err, ErrProviderNotFound) {
			return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeUnknownProvider, err.Error())
		}
		return Result{}, err
	}
	if !verifySignature(publicKey, s.genesisHash, summary, response.Signature) {
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeInvalidSignature, "signature does not verify against the provider's registered public key")
	}
	// ADR-050 stage 1, dual-accept: the Ed25519 signature above is still
	// required (pallet-escrow verifies it on-chain). A composite signature,
	// when present AND verifiable against the provider's registered composite
	// key, must verify (both halves) or the evidence is refused; it is then
	// stored for audit. One that cannot be checked (no registered key yet:
	// the provider's next join registers it) is ignored, never stored, and
	// never makes the evidence fail.
	var compositeSignature []byte
	if len(response.CompositeSignature) > 0 {
		compositeKey, err := s.repository.ProviderCompositeKey(ctx, providerID)
		if err != nil {
			return Result{}, err
		}
		if len(compositeKey) > 0 {
			if !verifyCompositeSignature(compositeKey, s.genesisHash, summary, response.CompositeSignature) {
				return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeInvalidSignature, "composite signature does not verify against the provider's registered composite key")
			}
			compositeSignature = response.CompositeSignature
		}
	}

	workload, err := s.repository.Workload(ctx, summary.WorkloadId)
	if err != nil {
		if errors.Is(err, ErrWorkloadNotFound) {
			return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeUnknownWorkload, err.Error())
		}
		return Result{}, err
	}
	if workload.ProviderID != providerID {
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeWorkloadProviderMismatch,
			"workload belongs to a different provider than the one presenting this evidence")
	}
	leaseID, err := strconv.ParseInt(summary.LeaseId, 10, 64)
	if err != nil || leaseID < 0 || leaseID != workload.LeaseID {
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeLeaseMismatch,
			fmt.Sprintf("evidence lease_id %q does not match the workload's own recorded lease %d", summary.LeaseId, workload.LeaseID))
	}

	schedule, ok := LookupPriceSchedule(CurrentPriceVersion)
	if !ok {
		// Cannot happen for CurrentPriceVersion in practice (it is
		// always a key of priceSchedules by construction) -- guarded
		// explicitly anyway rather than assuming that invariant holds
		// forever as the table grows.
		return s.reject(ctx, providerID, summary, summary.Sequence, OutcomeUnknownPriceVersion,
			fmt.Sprintf("current price version %d has no schedule", CurrentPriceVersion))
	}
	periodStart := time.Unix(int64(summary.PeriodStart), 0).UTC()
	// Unread, the date is not taken for unset: the statement is read again later.
	epoch, err := s.epochInForce(ctx)
	if err != nil {
		return Result{}, err
	}
	price := func(added Usage, baseline Baseline) (Charge, error) {
		// ADR-078 §4 (MU5): the counters a statement adds start at the previous
		// accepted statement, or at the workload's creation for the first one.
		// Charge them only when that start is inside the epoch, so usage from
		// before the epoch is never billed, even when the first accepted
		// statement comes after the epoch. The start is the server's own time
		// (MU7), never the provider's period_start.
		if !epoch.BaselineInEpoch(baseline) {
			return Charge{}, nil
		}
		start := baseline.WorkloadCreatedAt
		if baseline.PreviousAcceptedAt != nil {
			start = *baseline.PreviousAcceptedAt
		}
		return ChargeForPeriod(epoch, start, schedule, added.CPUCoreSeconds, added.RAMMBSeconds, added.StorageGBSeconds, added.NetworkEgressMB, added.NetworkIngressMB)
	}

	hash := evidenceHash(signedBytes(s.genesisHash, summary))
	acceptedAt := s.now().UTC()
	bound := workload.billingBound(acceptedAt)
	result, err := s.repository.AcceptEvidence(ctx, AcceptRequest{
		ProviderID:    providerID,
		WorkloadID:    summary.WorkloadId,
		LeaseID:       leaseID,
		ConsumerID:    workload.ConsumerID,
		Sequence:      summary.Sequence,
		PeriodStart:   periodStart,
		PeriodEnd:     periodEnd,
		SchemaVersion: summary.MeteringSchemaVersion,
		Totals: Usage{
			CPUCoreSeconds:   summary.CpuCoreSeconds,
			RAMMBSeconds:     summary.RamMbSeconds,
			StorageGBSeconds: summary.StorageGbSeconds,
			NetworkEgressMB:  summary.NetworkEgressMb,
			NetworkIngressMB: summary.NetworkIngressMb,
			GPUSeconds:       summary.GpuSeconds,
		},
		Bound:              &bound,
		FinalStatement:     summary.FinalStatement,
		Signature:          response.Signature,
		CompositeSignature: compositeSignature,
		EvidenceHash:       hash,
		PriceVersion:       CurrentPriceVersion,
		WorkloadCreatedAt:  workload.CreatedAt,
		AcceptedAt:         acceptedAt,
		Price:              price,
	})
	if err != nil {
		return Result{}, err
	}
	if result.Outcome != OutcomeAccepted && result.Outcome != OutcomeDuplicate && result.Outcome != OutcomeUnchanged {
		detail := fmt.Sprintf("sequence=%d", summary.Sequence)
		_ = s.repository.RecordRejection(ctx, Rejection{
			ProviderID: providerID, WorkloadID: &summary.WorkloadId, Sequence: &summary.Sequence,
			Reason: result.Outcome.String(), Detail: detail, EvidenceHash: &hash,
		})
	}
	return result, nil
}

func validateBounds(summary *sharedv1.MeteringSummary) error {
	if summary.WorkloadId == "" {
		return errors.New("workload_id is required")
	}
	if summary.LeaseId == "" {
		return errors.New("lease_id is required")
	}
	if summary.Sequence == 0 {
		return errors.New("sequence must be positive")
	}
	if summary.PeriodEnd < summary.PeriodStart {
		return errors.New("period_end must not precede period_start")
	}
	if summary.PeriodEnd-summary.PeriodStart > maxMeteringPeriodSeconds {
		return fmt.Errorf("period length %ds exceeds the maximum of %ds", summary.PeriodEnd-summary.PeriodStart, maxMeteringPeriodSeconds)
	}
	return nil
}

// reject writes an audit row (when enough is known to key one) and
// returns the corresponding Result -- the single place every rejection
// path in RecordUsage funnels through, so "never silently drop" cannot
// be forgotten on any one branch.
func (s *Service) reject(ctx context.Context, providerID string, summary *sharedv1.MeteringSummary, sequence uint64, outcome Outcome, detail string) (Result, error) {
	rejection := Rejection{ProviderID: providerID, Reason: outcome.String(), Detail: detail}
	if summary != nil {
		workloadID := summary.WorkloadId
		rejection.WorkloadID = &workloadID
		if sequence != 0 {
			rejection.Sequence = &sequence
		}
		hash := evidenceHash(signedBytes(s.genesisHash, summary))
		rejection.EvidenceHash = &hash
	}
	if err := s.repository.RecordRejection(ctx, rejection); err != nil {
		return Result{}, err
	}
	return Result{Outcome: outcome}, nil
}

// Dispute is issue #20's own acceptance criterion made concrete: "a
// flagged/conflicting evidence record must be inspectable, not silently
// resolved either way." A Dispute always starts (and, in this PR,
// stays) DisputeStatusOpen -- resolving one (paying the provider in
// full, refunding the payer, or anything in between) is ADR-029 §4.5's
// on-chain resolve_dispute, #21's job once pallet-escrow exists, not
// re-implemented here. This PR's scope is raising a dispute against an
// already-computed invoice line and making every raised dispute
// listable/inspectable -- explicitly not automatic resolution either
// way, matching the acceptance criterion's own wording.
type DisputeStatus string

const (
	DisputeStatusOpen                DisputeStatus = "open"
	DisputeStatusResolvedPayProvider DisputeStatus = "resolved_pay_provider"
	DisputeStatusResolvedRefundPayer DisputeStatus = "resolved_refund_payer"
)

type DisputeParty string

const (
	DisputePartyPayer    DisputeParty = "payer"
	DisputePartyProvider DisputeParty = "provider"
	DisputePartyOperator DisputeParty = "operator"
)

type Dispute struct {
	DisputeID     string
	InvoiceLineID string
	RaisedBy      DisputeParty
	Reason        string
	Status        DisputeStatus
	RaisedAt      time.Time
	// Reused is true when a payer's repeat was answered with the dispute that
	// was already open on the line, rather than a new one (MU11). It is not
	// stored.
	Reused bool `json:"-"`
}

// ErrDisputeLimitReached is returned when the tenant already holds the maximum
// number of open disputes. The database enforces the limit (migration 000034).
var ErrDisputeLimitReached = errors.New("metering: the tenant has too many open disputes")

var ErrInvoiceLineNotFound = errors.New("metering: invoice line not found")
var ErrInvalidDisputeParty = errors.New("metering: raised_by must be payer, provider, or operator")
var ErrEmptyDisputeReason = errors.New("metering: dispute reason is required")

// ErrDisputeNotFound is returned when no dispute has the given id.
var ErrDisputeNotFound = errors.New("metering: dispute not found")

// ErrDisputeNotOpen is returned when a dispute was already resolved.
var ErrDisputeNotOpen = errors.New("metering: dispute is not open")

// ErrDisputeResolverIsConsumer is returned when the tenant of an invoice line
// tries to decide a dispute on that line.
var ErrDisputeResolverIsConsumer = errors.New("metering: the tenant of an invoice line cannot decide its dispute")

// ErrInvalidDisputeOutcome is returned for an outcome other than the two
// resolved statuses.
var ErrInvalidDisputeOutcome = errors.New("metering: outcome must be resolved_pay_provider or resolved_refund_payer")

// RaiseDispute records a new, always-open dispute against
// `invoiceLineID`. It never resolves an existing dispute and never
// changes the invoice line itself -- see Dispute's doc comment for what
// is and is not implemented.
func (s *Service) RaiseDispute(ctx context.Context, invoiceLineID string, raisedBy DisputeParty, reason string) (Dispute, error) {
	if raisedBy != DisputePartyPayer && raisedBy != DisputePartyProvider && raisedBy != DisputePartyOperator {
		return Dispute{}, ErrInvalidDisputeParty
	}
	if reason == "" {
		return Dispute{}, ErrEmptyDisputeReason
	}
	exists, err := s.repository.InvoiceLineExists(ctx, invoiceLineID)
	if err != nil {
		return Dispute{}, err
	}
	if !exists {
		return Dispute{}, ErrInvoiceLineNotFound
	}
	return s.repository.InsertDispute(ctx, Dispute{
		InvoiceLineID: invoiceLineID,
		RaisedBy:      raisedBy,
		Reason:        reason,
		Status:        DisputeStatusOpen,
	})
}

// ResolveDispute records how an open dispute was decided. The outcome is
// stored only: moving money on the outcome is the on-chain resolve_dispute
// path, which this method does not reach.
func (s *Service) ResolveDispute(ctx context.Context, disputeID string, outcome DisputeStatus, actorID string, record ResolutionRecorder) (Dispute, error) {
	if outcome != DisputeStatusResolvedPayProvider && outcome != DisputeStatusResolvedRefundPayer {
		return Dispute{}, ErrInvalidDisputeOutcome
	}
	return s.repository.ResolveDispute(ctx, disputeID, outcome, actorID, record)
}

// ListDisputes returns every dispute ever raised against
// `invoiceLineID`, in the order the repository returns them -- the
// "inspectable" half of #20's acceptance criterion. Always includes
// disputes regardless of status (this PR never sets a non-open status,
// but a future resolution mechanism's disputes must remain listable
// here too).
func (s *Service) ListDisputes(ctx context.Context, invoiceLineID string) ([]Dispute, error) {
	return s.repository.ListDisputesForInvoiceLine(ctx, invoiceLineID)
}
