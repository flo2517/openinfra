package metering

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

// memoryRepository is a from-scratch fake of Repository for fast,
// database-free unit tests -- mirroring PostgresRepository's exact
// accept/duplicate/conflicting/out-of-order semantics (including the
// single-lock-per-workload atomicity AcceptEvidence's own doc comment
// describes) so these tests exercise the real decision logic, not a
// simplified stand-in.
type memoryRepository struct {
	mu sync.Mutex

	publicKeys    map[string]ed25519.PublicKey
	compositeKeys map[string][]byte
	// compositeSignatures records the composite signature AcceptEvidence
	// was given, by evidence id.
	compositeSignatures map[string][]byte
	workloads           map[string]WorkloadRef

	cursors        map[string]uint64 // key: providerID+"/"+workloadID
	totals         map[string]Usage  // key: providerID+"/"+leaseID+"/"+workloadID
	billed         map[string]Usage  // same key: what was billed in all
	lastPeriodEnd  map[string]*time.Time
	lastAccepted   map[string]*time.Time
	evidenceBySeq  map[string]storedEvidence
	invoiceByEvID  map[string]storedInvoiceLine
	rejections     []Rejection
	disputes       map[string]Dispute
	invoiceLineIDs map[string]bool
}

type storedEvidence struct {
	evidenceID string
	hash       [32]byte
}

type storedInvoiceLine struct {
	invoiceLineID string
	totalAmount   uint64
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{
		publicKeys:          make(map[string]ed25519.PublicKey),
		compositeKeys:       make(map[string][]byte),
		compositeSignatures: make(map[string][]byte),
		workloads:           make(map[string]WorkloadRef),
		cursors:             make(map[string]uint64),
		totals:              make(map[string]Usage),
		billed:              make(map[string]Usage),
		lastPeriodEnd:       make(map[string]*time.Time),
		lastAccepted:        make(map[string]*time.Time),
		evidenceBySeq:       make(map[string]storedEvidence),
		invoiceByEvID:       make(map[string]storedInvoiceLine),
		disputes:            make(map[string]Dispute),
		invoiceLineIDs:      make(map[string]bool),
	}
}

func cursorKey(providerID, workloadID string) string { return providerID + "/" + workloadID }
func seqKey(providerID, workloadID string, sequence uint64) string {
	return fmt.Sprintf("%s/%s/%d", providerID, workloadID, sequence)
}

func (r *memoryRepository) ProviderPublicKey(_ context.Context, providerID string) (ed25519.PublicKey, error) {
	key, ok := r.publicKeys[providerID]
	if !ok {
		return nil, ErrProviderNotFound
	}
	return key, nil
}

func (r *memoryRepository) ProviderCompositeKey(_ context.Context, providerID string) ([]byte, error) {
	return r.compositeKeys[providerID], nil
}

func (r *memoryRepository) Workload(_ context.Context, workloadID string) (WorkloadRef, error) {
	ref, ok := r.workloads[workloadID]
	if !ok {
		return WorkloadRef{}, ErrWorkloadNotFound
	}
	return ref, nil
}

func (r *memoryRepository) AcceptEvidence(_ context.Context, request AcceptRequest) (Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := cursorKey(request.ProviderID, request.WorkloadID)
	last := r.cursors[key]
	if request.Sequence <= last {
		existing, ok := r.evidenceBySeq[seqKey(request.ProviderID, request.WorkloadID, request.Sequence)]
		if !ok {
			return Result{Outcome: OutcomeOutOfOrder}, nil
		}
		if existing.hash != request.EvidenceHash {
			return Result{Outcome: OutcomeConflictingEvidence, EvidenceID: existing.evidenceID}, nil
		}
		invoice := r.invoiceByEvID[existing.evidenceID]
		return Result{
			Outcome: OutcomeDuplicate, EvidenceID: existing.evidenceID,
			InvoiceLineID: invoice.invoiceLineID, TotalAmount: invoice.totalAmount,
		}, nil
	}

	totalsKey := fmt.Sprintf("%s/%d/%s", request.ProviderID, request.LeaseID, request.WorkloadID)
	added, ok := request.Totals.Since(r.totals[totalsKey])
	if !ok {
		return Result{Outcome: OutcomeTotalsDecreased}, nil
	}
	// MU4: a statement that moved no total is not stored unless it is the first
	// or a final one. Nothing else changes: the cursor stays where it was.
	prevEnd := r.lastPeriodEnd[totalsKey]
	if prevEnd != nil && added.IsZero() && !request.FinalStatement {
		return Result{Outcome: OutcomeUnchanged}, nil
	}
	billed := r.billed[totalsKey]
	if request.Bound != nil {
		added = request.Totals.Billable(request.Bound.InAll(), billed).AtMost(request.Bound.Since(r.lastAccepted[totalsKey]))
	}
	// MU7: the baseline is the time the previous statement was accepted, never
	// the provider's period end.
	charge, err := request.Price(added, Baseline{PreviousAcceptedAt: r.lastAccepted[totalsKey], WorkloadCreatedAt: request.WorkloadCreatedAt})
	if err != nil {
		return Result{Outcome: OutcomeChargeOverflow}, nil
	}
	r.totals[totalsKey] = request.Totals
	r.billed[totalsKey] = Usage{
		CPUCoreSeconds: billed.CPUCoreSeconds + added.CPUCoreSeconds, RAMMBSeconds: billed.RAMMBSeconds + added.RAMMBSeconds,
		StorageGBSeconds: billed.StorageGBSeconds + added.StorageGBSeconds, NetworkEgressMB: billed.NetworkEgressMB + added.NetworkEgressMB,
		NetworkIngressMB: billed.NetworkIngressMB + added.NetworkIngressMB, GPUSeconds: billed.GPUSeconds + added.GPUSeconds,
	}
	periodEnd := request.PeriodEnd
	r.lastPeriodEnd[totalsKey] = &periodEnd
	// MU7b: the earlier of the provider's period end and the receipt time.
	accepted := request.AcceptedAt
	if request.PeriodEnd.Before(accepted) {
		accepted = request.PeriodEnd
	}
	r.lastAccepted[totalsKey] = &accepted

	r.cursors[key] = request.Sequence
	evidenceID := uuid.NewString()
	r.evidenceBySeq[seqKey(request.ProviderID, request.WorkloadID, request.Sequence)] = storedEvidence{
		evidenceID: evidenceID, hash: request.EvidenceHash,
	}
	r.compositeSignatures[evidenceID] = request.CompositeSignature
	if charge.TotalAmount == 0 {
		// MU4: a zero charge writes no invoice line.
		return Result{Outcome: OutcomeAccepted, EvidenceID: evidenceID}, nil
	}
	invoiceLineID := uuid.NewString()
	r.invoiceByEvID[evidenceID] = storedInvoiceLine{invoiceLineID: invoiceLineID, totalAmount: charge.TotalAmount}
	r.invoiceLineIDs[invoiceLineID] = true
	return Result{Outcome: OutcomeAccepted, EvidenceID: evidenceID, InvoiceLineID: invoiceLineID, TotalAmount: charge.TotalAmount}, nil
}

func (r *memoryRepository) RecordRejection(_ context.Context, rejection Rejection) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rejections = append(r.rejections, rejection)
	return nil
}

func (r *memoryRepository) InvoiceLineExists(_ context.Context, invoiceLineID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.invoiceLineIDs[invoiceLineID], nil
}

func (r *memoryRepository) InsertDispute(_ context.Context, dispute Dispute) (Dispute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Same rule as the database (migration 000034): one open dispute per line and party.
	for _, existing := range r.disputes {
		if existing.InvoiceLineID == dispute.InvoiceLineID && existing.RaisedBy == dispute.RaisedBy && existing.Status == DisputeStatusOpen {
			existing.Reused = true
			return existing, nil
		}
	}
	dispute.DisputeID = uuid.NewString()
	dispute.RaisedAt = time.Now().UTC()
	r.disputes[dispute.DisputeID] = dispute
	return dispute, nil
}

func (r *memoryRepository) GetDispute(_ context.Context, disputeID string) (Dispute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	dispute, ok := r.disputes[disputeID]
	if !ok {
		return Dispute{}, fmt.Errorf("dispute %s not found", disputeID)
	}
	return dispute, nil
}

// The memory repository keeps no invoice lines, so the consumer rule is checked
// by the Postgres repository only.
func (r *memoryRepository) ResolveDispute(_ context.Context, disputeID string, outcome DisputeStatus, _ string, _ ResolutionRecorder) (Dispute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	dispute, ok := r.disputes[disputeID]
	if !ok {
		return Dispute{}, ErrDisputeNotFound
	}
	if dispute.Status != DisputeStatusOpen {
		return Dispute{}, ErrDisputeNotOpen
	}
	dispute.Status = outcome
	r.disputes[disputeID] = dispute
	return dispute, nil
}

func (r *memoryRepository) ListDisputesForInvoiceLine(_ context.Context, invoiceLineID string) ([]Dispute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var disputes []Dispute
	for _, dispute := range r.disputes {
		if dispute.InvoiceLineID == invoiceLineID {
			disputes = append(disputes, dispute)
		}
	}
	return disputes, nil
}

func (r *memoryRepository) lastRejection() (Rejection, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rejections) == 0 {
		return Rejection{}, false
	}
	return r.rejections[len(r.rejections)-1], true
}
