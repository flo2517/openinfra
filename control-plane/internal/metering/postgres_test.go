package metering

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/compositesig"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"

	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/migrations"
)

// newMeteringTestPool isolates each test run into its own schema
// against OPENINFRA_TEST_DATABASE_URL, the same convention every other
// Postgres-backed package's tests use (see testsupport.RequireDatabaseURL's
// own doc comment for why this fails in CI rather than skipping).
func newMeteringTestPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	databaseURL := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "metering_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %q`, schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, fmt.Sprintf(`DROP SCHEMA %q CASCADE`, schema)) })

	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

type postgresFixture struct {
	pool       *pgxpool.Pool
	service    *Service
	providerID string
	workloadID string
	ownerID    string
	privateKey ed25519.PrivateKey
	now        time.Time
}

func newPostgresFixture(t *testing.T) (context.Context, *postgresFixture) {
	t.Helper()
	ctx, pool := newMeteringTestPool(t)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	providerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at)
		VALUES ($1,$2,'1','0.1.0','',$3,0,now())`,
		providerID, []byte(publicKey), []byte("{}"),
	); err != nil {
		t.Fatalf("seed provider: %v", err)
	}

	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'metering-test-owner')`, ownerID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}

	workloadID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','RUNNING',$6,42,'container-1')`,
		workloadID, uuid.NewString(), ownerID, make([]byte, 32), []byte("definition"), providerID,
	); err != nil {
		t.Fatalf("seed workload: %v", err)
	}

	repository := NewPostgresRepository(pool)
	service := NewService(repository)
	fixedNow := time.Unix(1_700_000_000, 0).UTC()
	service.now = func() time.Time { return fixedNow }

	return ctx, &postgresFixture{
		pool: pool, service: service, providerID: providerID, workloadID: workloadID,
		ownerID: ownerID, privateKey: privateKey, now: fixedNow,
	}
}

// signedResponse builds a valid, signed GetUsageSummaryResponse for
// this fixture's provider/workload/lease (lease_id 42, matching the
// seeded workloads row), mirroring testFixture.signedResponse in
// service_test.go.
func (f *postgresFixture) signedResponse(sequence, periodEnd uint64) *agentv1.GetUsageSummaryResponse {
	summary := &sharedv1.MeteringSummary{
		WorkloadId: f.workloadID, LeaseId: "42", Sequence: sequence,
		PeriodStart: periodEnd - 1, PeriodEnd: periodEnd, MeteringSchemaVersion: 1,
		CpuCoreSeconds: 10, RamMbSeconds: 20, StorageGbSeconds: 30,
		NetworkEgressMb: 5, NetworkIngressMb: 5, GpuSeconds: 0,
	}
	signature := ed25519.Sign(f.privateKey, signedBytes(summary))
	return &agentv1.GetUsageSummaryResponse{Summary: summary, Signature: signature}
}

func TestPostgresRecordUsageAcceptsAndPersistsAnInvoiceLine(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))

	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", result.Outcome)
	}

	var storedTotal int64
	var consumerID string
	err = f.pool.QueryRow(ctx, `SELECT total_amount, consumer_id::text FROM invoice_lines WHERE invoice_line_id = $1`, result.InvoiceLineID).
		Scan(&storedTotal, &consumerID)
	if err != nil {
		t.Fatalf("read invoice line: %v", err)
	}
	if uint64(storedTotal) != result.TotalAmount {
		t.Fatalf("stored total_amount = %d, want %d", storedTotal, result.TotalAmount)
	}
	if consumerID != f.ownerID {
		t.Fatalf("consumer_id = %s, want the workload's owner %s", consumerID, f.ownerID)
	}

	var evidenceCount int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM metering_evidence WHERE evidence_id = $1`, result.EvidenceID).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount != 1 {
		t.Fatalf("metering_evidence rows for this evidence_id = %d, want 1", evidenceCount)
	}
}

// TestPostgresRecordUsageDuplicateDoesNotInsertASecondRow is the
// database-level half of the "duplicate reports... must not double-bill"
// acceptance criterion: an identical resubmission must not create a
// second metering_evidence or invoice_lines row.
func TestPostgresRecordUsageDuplicateDoesNotInsertASecondRow(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))

	first, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || first.Outcome != OutcomeAccepted {
		t.Fatalf("first submission: outcome=%s err=%v", first.Outcome, err)
	}
	second, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil {
		t.Fatalf("second submission: %v", err)
	}
	if second.Outcome != OutcomeDuplicate {
		t.Fatalf("outcome = %s, want duplicate", second.Outcome)
	}

	var evidenceCount, invoiceCount int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM metering_evidence WHERE provider_id = $1 AND workload_id = $2`, f.providerID, f.workloadID).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM invoice_lines WHERE provider_id = $1 AND workload_id = $2`, f.providerID, f.workloadID).Scan(&invoiceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount != 1 || invoiceCount != 1 {
		t.Fatalf("evidence rows=%d invoice rows=%d, want 1/1 -- a duplicate retry must not double-bill", evidenceCount, invoiceCount)
	}
}

// TestPostgresRejectionsAreAppendOnlyAndInspectable exercises the
// "missing/late/conflicting evidence never becomes silent billable
// success" criterion at the database boundary: a rejected submission is
// persisted to metering_evidence_rejections, not just logged and
// forgotten.
func TestPostgresRejectionsAreAppendOnlyAndInspectable(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	response.Signature[0] ^= 0xFF // corrupt the signature

	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if result.Outcome != OutcomeInvalidSignature {
		t.Fatalf("outcome = %s, want invalid_signature", result.Outcome)
	}

	var reason string
	err = f.pool.QueryRow(ctx, `
		SELECT reason FROM metering_evidence_rejections
		WHERE provider_id = $1 ORDER BY received_at DESC LIMIT 1`, f.providerID,
	).Scan(&reason)
	if err != nil {
		t.Fatalf("read rejection: %v", err)
	}
	if reason != "invalid_signature" {
		t.Fatalf("reason = %s, want invalid_signature", reason)
	}
}

// TestPostgresConcurrentSubmissionsForTheSameWorkloadDoNotDoubleAccept
// is the concurrency-safety property AcceptEvidence's own doc comment
// describes: two callers racing to submit the same fresh sequence for
// the same workload must not both succeed.
func TestPostgresConcurrentSubmissionsForTheSameWorkloadDoNotDoubleAccept(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))

	results := make(chan Result, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			result, err := f.service.RecordUsage(ctx, f.providerID, response)
			results <- result
			errs <- err
		}()
	}
	var outcomes []Outcome
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent RecordUsage: %v", err)
		}
		outcomes = append(outcomes, (<-results).Outcome)
	}
	accepted := 0
	for _, outcome := range outcomes {
		if outcome == OutcomeAccepted {
			accepted++
		}
	}
	// Exactly one call observes a fresh accept; the other, racing for
	// the same lock, sees the now-advanced cursor and classifies as a
	// duplicate (identical content) once it re-reads under the lock.
	if accepted != 1 {
		t.Fatalf("accepted count = %d, want exactly 1 (outcomes: %v)", accepted, outcomes)
	}

	var evidenceCount int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM metering_evidence WHERE provider_id = $1 AND workload_id = $2`, f.providerID, f.workloadID).Scan(&evidenceCount); err != nil {
		t.Fatal(err)
	}
	if evidenceCount != 1 {
		t.Fatalf("evidence rows = %d, want exactly 1", evidenceCount)
	}
}

func TestPostgresDisputeLifecycleIsInspectable(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	accepted, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || accepted.Outcome != OutcomeAccepted {
		t.Fatalf("priming acceptance: outcome=%s err=%v", accepted.Outcome, err)
	}

	dispute, err := f.service.RaiseDispute(ctx, accepted.InvoiceLineID, DisputePartyProvider, "usage understated")
	if err != nil {
		t.Fatalf("RaiseDispute: %v", err)
	}
	if dispute.Status != DisputeStatusOpen {
		t.Fatalf("status = %s, want open", dispute.Status)
	}

	disputes, err := f.service.ListDisputes(ctx, accepted.InvoiceLineID)
	if err != nil {
		t.Fatalf("ListDisputes: %v", err)
	}
	if len(disputes) != 1 || disputes[0].DisputeID != dispute.DisputeID {
		t.Fatalf("ListDisputes = %+v, want exactly the raised dispute", disputes)
	}
}

// TestPostgresAcceptanceEnqueuesSettlementOutboxRow is issue #51 slice
// 1's core enqueue guarantee (design §3.2/§3.4 layer 1): accepting
// evidence writes the escrow_settlements outbox row in the SAME
// transaction, with the evidence's own lease/sequence/period/charge, so
// accepted evidence and its chain-settlement intent commit or roll back
// together.
func TestPostgresAcceptanceEnqueuesSettlementOutboxRow(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))

	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || result.Outcome != OutcomeAccepted {
		t.Fatalf("acceptance: outcome=%s err=%v", result.Outcome, err)
	}

	var (
		settlementID string
		leaseID      int64
		sequence     int64
		kind         string
		chargeTotal  int64
		status       string
		attempts     int
		evidenceID   string
	)
	err = f.pool.QueryRow(ctx, `
		SELECT settlement_id, lease_id, sequence, kind, charge_total, status, attempts, evidence_id
		FROM escrow_settlements WHERE evidence_id = $1`, result.EvidenceID).
		Scan(&settlementID, &leaseID, &sequence, &kind, &chargeTotal, &status, &attempts, &evidenceID)
	if err != nil {
		t.Fatalf("read settlement outbox row: %v", err)
	}
	if leaseID != 42 || sequence != 1 {
		t.Fatalf("outbox lease/sequence = %d/%d, want 42/1", leaseID, sequence)
	}
	if kind != "stream" {
		t.Fatalf("outbox kind = %s, want stream (not a final statement)", kind)
	}
	if chargeTotal != int64(result.TotalAmount) {
		t.Fatalf("outbox charge_total = %d, want the accepted charge %d", chargeTotal, result.TotalAmount)
	}
	if status != "queued" || attempts != 0 {
		t.Fatalf("outbox status/attempts = %s/%d, want queued/0", status, attempts)
	}
	if evidenceID != result.EvidenceID {
		t.Fatalf("outbox evidence_id = %s, want %s", evidenceID, result.EvidenceID)
	}
}

// TestPostgresFinalStatementEnqueuesTheClosingSettlement: the signed flag
// is stored with the evidence and makes the outbox row terminal (ADR-029
// Amendment 1).
func TestPostgresFinalStatementEnqueuesTheClosingSettlement(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	response.Summary.FinalStatement = true
	response.Signature = ed25519.Sign(f.privateKey, signedBytes(response.Summary))

	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || result.Outcome != OutcomeAccepted {
		t.Fatalf("acceptance: outcome=%s err=%v", result.Outcome, err)
	}
	var (
		kind  string
		final bool
	)
	if err := f.pool.QueryRow(ctx, `
		SELECT es.kind, me.final_statement
		FROM escrow_settlements es JOIN metering_evidence me USING (evidence_id)
		WHERE es.evidence_id = $1`, result.EvidenceID).Scan(&kind, &final); err != nil {
		t.Fatalf("read outbox row: %v", err)
	}
	if kind != "terminal" || !final {
		t.Fatalf("outbox kind/final_statement = %s/%t, want terminal/true", kind, final)
	}
}

// TestPostgresDuplicateAcceptanceDoesNotDuplicateOutboxRow: the UNIQUE
// (lease_id, sequence) key plus ON CONFLICT DO NOTHING make a duplicated
// acceptance a structural no-op for the outbox -- the exactly-once
// enqueue key of design §3.4 layer 1.
func TestPostgresDuplicateAcceptanceDoesNotDuplicateOutboxRow(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))

	first, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || first.Outcome != OutcomeAccepted {
		t.Fatalf("first acceptance: outcome=%s err=%v", first.Outcome, err)
	}
	second, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || second.Outcome != OutcomeDuplicate {
		t.Fatalf("second acceptance: outcome=%s err=%v", second.Outcome, err)
	}

	var count int
	if err := f.pool.QueryRow(ctx, `
		SELECT count(*) FROM escrow_settlements WHERE lease_id = 42 AND sequence = 1`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("outbox rows for (42, 1) = %d, want exactly 1", count)
	}
}

// TestPostgresRejectedAcceptanceEnqueuesNothing: a quarantined submission
// (here: a corrupted signature) writes its rejection audit row but never
// a settlement outbox row -- the outbox only ever carries accepted
// evidence.
func TestPostgresRejectedAcceptanceEnqueuesNothing(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	response.Signature[0] ^= 0xFF

	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || result.Outcome != OutcomeInvalidSignature {
		t.Fatalf("outcome = %s, want invalid_signature (err=%v)", result.Outcome, err)
	}

	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM escrow_settlements`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("outbox rows = %d, want 0 for a rejected acceptance", count)
	}
}

// TestPostgresAcceptanceWithoutPositiveLeaseSkipsOutboxEnqueue covers the
// documented guard: metering_evidence admits lease_id >= 0 (a workload
// not yet leased can carry evidence), while the outbox requires a
// positive lease id -- there is no on-chain lease to settle against
// otherwise, and a CHECK violation must not change #20's shipped
// accept behavior for otherwise-valid evidence.
func TestPostgresAcceptanceWithoutPositiveLeaseSkipsOutboxEnqueue(t *testing.T) {
	ctx, f := newPostgresFixture(t)

	unleasedWorkloadID := uuid.NewString()
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','REQUESTED',$6,NULL,'')`,
		unleasedWorkloadID, uuid.NewString(), f.ownerID, bytes.Repeat([]byte{0x02}, 32), []byte("definition"), f.providerID); err != nil {
		t.Fatalf("seed unleased workload: %v", err)
	}

	summary := &sharedv1.MeteringSummary{
		WorkloadId: unleasedWorkloadID, LeaseId: "0", Sequence: 1,
		PeriodStart: uint64(f.now.Unix()) - 1, PeriodEnd: uint64(f.now.Unix()),
		MeteringSchemaVersion: 1,
		CpuCoreSeconds:        10, RamMbSeconds: 20, StorageGbSeconds: 30,
		NetworkEgressMb: 5, NetworkIngressMb: 5, GpuSeconds: 0,
	}
	signature := ed25519.Sign(f.privateKey, signedBytes(summary))
	result, err := f.service.RecordUsage(ctx, f.providerID, &agentv1.GetUsageSummaryResponse{Summary: summary, Signature: signature})
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted (evidence acceptance must not change)", result.Outcome)
	}

	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM escrow_settlements WHERE lease_id = 0`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("outbox rows for lease 0 = %d, want 0 (no on-chain lease to settle)", count)
	}
}

// ADR-050 stage 1 against a real Postgres: a verified composite signature is
// persisted next to the Ed25519 one (migration 000027), an unregistered
// provider's is not, and the schema bounds its size.
func TestPostgresStoresTheVerifiedCompositeSignature(t *testing.T) {
	ctx, f := newPostgresFixture(t)

	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	composite, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	f.privateKey = ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	if _, err := f.pool.Exec(ctx, `UPDATE providers SET public_key = $2, composite_public_key = $3 WHERE provider_id = $1`,
		f.providerID, []byte(f.privateKey.Public().(ed25519.PublicKey)), composite.PublicKey()); err != nil {
		t.Fatalf("register composite key: %v", err)
	}

	response := f.signedResponse(1, uint64(f.now.Unix()))
	response.CompositeSignature, err = composite.Sign(CompositeContext, signedBytes(response.Summary))
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.service.RecordUsage(ctx, f.providerID, response)
	if err != nil || result.Outcome != OutcomeAccepted {
		t.Fatalf("RecordUsage = %+v, %v; want accepted", result, err)
	}
	var stored []byte
	if err := f.pool.QueryRow(ctx, `SELECT composite_signature FROM metering_evidence WHERE evidence_id = $1`, result.EvidenceID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, response.CompositeSignature) {
		t.Fatal("composite signature was not persisted with the evidence")
	}

	// A legacy submission for the same provider stores NULL.
	legacy, err := f.service.RecordUsage(ctx, f.providerID, f.signedResponse(2, uint64(f.now.Unix())))
	if err != nil || legacy.Outcome != OutcomeAccepted {
		t.Fatalf("legacy RecordUsage = %+v, %v", legacy, err)
	}
	var legacyStored []byte
	if err := f.pool.QueryRow(ctx, `SELECT composite_signature FROM metering_evidence WHERE evidence_id = $1`, legacy.EvidenceID).Scan(&legacyStored); err != nil {
		t.Fatal(err)
	}
	if legacyStored != nil {
		t.Fatal("a legacy submission must store NULL, not an empty signature")
	}

	// The schema bounds the column independently of the application.
	if _, err := f.pool.Exec(ctx, `UPDATE metering_evidence SET composite_signature = $2 WHERE evidence_id = $1`, result.EvidenceID, []byte("short")); err == nil {
		t.Fatal("schema accepted a composite signature of the wrong size")
	}
}

// Only the signed final_statement flag makes a settlement terminal: the chain
// refuses any other statement on complete_and_payout, so evidence accepted
// while the workload is STOPPING stays a stream unless the Agent signed it as
// final (issue #237, ADR-029 Amendment 1).
func TestPostgresEvidenceForAStoppingWorkloadIsNotTerminalByItself(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	if _, err := f.pool.Exec(ctx, `UPDATE workloads SET state = 'STOPPING' WHERE lease_id = 42`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.RecordUsage(ctx, f.providerID, f.signedResponse(1, uint64(f.now.Unix()))); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	var kind string
	if err := f.pool.QueryRow(ctx, `SELECT kind FROM escrow_settlements WHERE lease_id = 42 AND sequence = 1`).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != "stream" {
		t.Fatalf("settlement kind = %s, want stream without the signed flag", kind)
	}
}

func TestPostgresEvidenceForARunningWorkloadStaysStream(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	if _, err := f.service.RecordUsage(ctx, f.providerID, f.signedResponse(1, uint64(f.now.Unix()))); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	var kind string
	if err := f.pool.QueryRow(ctx, `SELECT kind FROM escrow_settlements WHERE lease_id = 42 AND sequence = 1`).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != "stream" {
		t.Fatalf("settlement kind = %s, want stream for a running workload", kind)
	}
}

// TestPostgresBillsWhatTotalsAdd covers the running totals (ADR-029
// Amendment 1) at the database boundary: a later statement is priced for what
// it adds, covering any that never arrived, and one with a lower total is
// refused without moving the cursor.
func TestPostgresBillsWhatTotalsAdd(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	submit := func(sequence, cpu uint64) Result {
		t.Helper()
		response := f.signedResponse(sequence, uint64(f.now.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes(response.Summary))
		result, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		return result
	}

	first := submit(1, 1_000)
	// Statements 2 to 6 never arrive.
	later := submit(7, 7_000)
	if first.Outcome != OutcomeAccepted || later.Outcome != OutcomeAccepted {
		t.Fatalf("outcomes = %s, %s", first.Outcome, later.Outcome)
	}
	if lower := submit(8, 6_999); lower.Outcome != OutcomeTotalsDecreased {
		t.Fatalf("outcome = %s, want totals_decreased", lower.Outcome)
	}
	// The refused sequence was not consumed, and unchanged totals cost nothing.
	same := submit(8, 7_000)
	if same.Outcome != OutcomeAccepted || same.TotalAmount != 0 {
		t.Fatalf("same totals: outcome=%s amount=%d", same.Outcome, same.TotalAmount)
	}

	var added, signed int64
	if err := f.pool.QueryRow(ctx, `SELECT cpu_core_seconds, total_cpu_core_seconds FROM metering_evidence WHERE evidence_id = $1`, later.EvidenceID).Scan(&added, &signed); err != nil {
		t.Fatal(err)
	}
	if added != 6_000 || signed != 7_000 {
		t.Fatalf("stored added=%d signed=%d, want 6000 and 7000", added, signed)
	}
	schedule, ok := LookupPriceSchedule(CurrentPriceVersion)
	if !ok {
		t.Fatal("no current price schedule")
	}
	want, err := ComputeCharge(schedule, 6_000, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if later.TotalAmount != want.TotalAmount {
		t.Fatalf("amount = %d, want %d", later.TotalAmount, want.TotalAmount)
	}
}

// A row written before statements carried totals has zero total_* columns: the
// first totals of a lease already running are billed as they are.
func TestPostgresRowsFromBeforeTotalsCountAsZero(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	submit := func(sequence, cpu uint64) Result {
		t.Helper()
		response := f.signedResponse(sequence, uint64(f.now.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes(response.Summary))
		result, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		return result
	}

	old := submit(1, 5_000)
	if _, err := f.pool.Exec(ctx, `UPDATE metering_evidence SET total_cpu_core_seconds = 0 WHERE evidence_id = $1`, old.EvidenceID); err != nil {
		t.Fatal(err)
	}
	first := submit(2, 300)
	if first.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", first.Outcome)
	}
	var added int64
	if err := f.pool.QueryRow(ctx, `SELECT cpu_core_seconds FROM metering_evidence WHERE evidence_id = $1`, first.EvidenceID).Scan(&added); err != nil {
		t.Fatal(err)
	}
	if added != 300 {
		t.Fatalf("added = %d, want 300", added)
	}
}

// A lease number can start again on a new chain while the ledger is kept: the
// totals of another workload under that number do not count.
func TestPostgresTotalsOfAnotherWorkloadUnderTheSameLeaseDoNotCount(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	submit := func(sequence, cpu uint64) Result {
		t.Helper()
		response := f.signedResponse(sequence, uint64(f.now.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes(response.Summary))
		result, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		return result
	}

	old := submit(1, 5_000)
	earlier := uuid.NewString()
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state, provider_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','STOPPED',$6)`,
		earlier, uuid.NewString(), f.ownerID, make([]byte, 32), []byte("definition"), f.providerID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE metering_evidence SET workload_id = $2 WHERE evidence_id = $1`, old.EvidenceID, earlier); err != nil {
		t.Fatal(err)
	}
	if first := submit(2, 300); first.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", first.Outcome)
	}
}
