package metering

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/keyinforce"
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
		                        provider_id, lease_id, container_id, created_at,
		                        reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb,
		                        reserved_ingress_mbps, reserved_egress_mbps)
		VALUES ($1,$2,$3,$4,$5,'test-image','RUNNING',$6,42,'container-1',$7,64000,1048576,1048576,1000,1000)`,
		workloadID, uuid.NewString(), ownerID, make([]byte, 32), []byte("definition"), providerID,
		time.Unix(1_700_000_000, 0).UTC().Add(-30*time.Minute),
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
	signature := ed25519.Sign(f.privateKey, signedBytes([32]byte{}, summary))
	return &agentv1.GetUsageSummaryResponse{Summary: summary, Signature: signature}
}

func TestPostgresRecordUsageAcceptsAndPersistsAnInvoiceLine(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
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
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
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
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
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

// The signed final flag is stored as signed: false for an ordinary statement,
// true for the closing one (ADR-029 Amendment 1).
func TestPostgresStoresTheSignedFinalFlag(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	for sequence, final := range []bool{false, true} {
		response := f.signedResponse(uint64(sequence+1), uint64(f.now.Unix()))
		response.Summary.FinalStatement = final
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
		result, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil || result.Outcome != OutcomeAccepted {
			t.Fatalf("acceptance: outcome=%s err=%v", result.Outcome, err)
		}
		var stored bool
		if err := f.pool.QueryRow(ctx, `SELECT final_statement FROM metering_evidence WHERE evidence_id = $1`,
			result.EvidenceID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != final {
			t.Fatalf("stored final_statement = %t, signed %t", stored, final)
		}
	}
}

// metering_evidence admits lease_id 0: a workload not yet leased can carry
// evidence.
func TestPostgresAcceptsEvidenceOfAnUnleasedWorkload(t *testing.T) {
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
	signature := ed25519.Sign(f.privateKey, signedBytes([32]byte{}, summary))
	result, err := f.service.RecordUsage(ctx, f.providerID, &agentv1.GetUsageSummaryResponse{Summary: summary, Signature: signature})
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted (evidence acceptance must not change)", result.Outcome)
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
	response.CompositeSignature, err = composite.Sign(CompositeContext, signedBytes([32]byte{}, response.Summary))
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
	legacyResponse := f.signedResponse(2, uint64(f.now.Unix()))
	legacyResponse.Summary.CpuCoreSeconds += 1
	legacyResponse.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, legacyResponse.Summary))
	legacy, err := f.service.RecordUsage(ctx, f.providerID, legacyResponse)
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

// TestPostgresBillsWhatTotalsAdd covers the running totals (ADR-029
// Amendment 1) at the database boundary: a later statement is priced for what
// it adds, covering any that never arrived, and one with a lower total is
// refused without moving the cursor.
func TestPostgresBillsWhatTotalsAdd(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	submit := func(sequence, cpu uint64) Result {
		t.Helper()
		// One statement an hour, so each has time for what it adds.
		at := f.now.Add(time.Duration(sequence) * time.Hour)
		f.service.now = func() time.Time { return at }
		response := f.signedResponse(sequence, uint64(at.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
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
	if same.Outcome != OutcomeUnchanged || same.TotalAmount != 0 {
		t.Fatalf("same totals: outcome=%s amount=%d, want unchanged and nothing billed", same.Outcome, same.TotalAmount)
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
		// One statement an hour, so each has time for what it adds.
		at := f.now.Add(time.Duration(sequence) * time.Hour)
		f.service.now = func() time.Time { return at }
		response := f.signedResponse(sequence, uint64(at.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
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
		// One statement an hour, so each has time for what it adds.
		at := f.now.Add(time.Duration(sequence) * time.Hour)
		f.service.now = func() time.Time { return at }
		response := f.signedResponse(sequence, uint64(at.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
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

// The collector reads a RUNNING workload, then a workload that stopped within
// the grace window, and stops reading it once an accepted final statement is
// stored. A workload that stopped long ago is not read at all.
func TestPostgresCollectableWorkloadsFollowTheFinalStatement(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	repository := NewPostgresRepository(f.pool)
	list := func() []string {
		t.Helper()
		running, err := repository.ListRunningWorkloads(ctx, "", 100)
		if err != nil {
			t.Fatalf("ListRunningWorkloads: %v", err)
		}
		stopped, err := repository.ListFinalStatementWorkloads(ctx, "", 100)
		if err != nil {
			t.Fatalf("ListFinalStatementWorkloads: %v", err)
		}
		var ids []string
		for _, w := range append(running, stopped...) {
			ids = append(ids, w.WorkloadID)
		}
		return ids
	}
	contains := func(ids []string, want string) bool {
		for _, id := range ids {
			if id == want {
				return true
			}
		}
		return false
	}

	if !contains(list(), f.workloadID) {
		t.Fatalf("a RUNNING workload must be collectable")
	}

	if _, err := f.pool.Exec(ctx, `UPDATE workloads SET state='STOPPED', updated_at=now() WHERE workload_id=$1`, f.workloadID); err != nil {
		t.Fatal(err)
	}
	if !contains(list(), f.workloadID) {
		t.Fatalf("a workload that just stopped must still be collectable for its final statement")
	}

	response := f.signedResponse(1, uint64(f.now.Unix()))
	response.Summary.FinalStatement = true
	response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
	if result, err := f.service.RecordUsage(ctx, f.providerID, response); err != nil || result.Outcome != OutcomeAccepted {
		t.Fatalf("final statement: outcome=%s err=%v", result.Outcome, err)
	}
	if contains(list(), f.workloadID) {
		t.Fatalf("a workload with an accepted final statement must stop being collected")
	}

	// MU10: a lookup by id returns only the workloads still eligible: this one has
	// its final statement, so it is not looked up again.
	found, err := repository.LookupWorkloads(ctx, []string{f.workloadID})
	if err != nil {
		t.Fatalf("LookupWorkloads: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("a workload with its final statement must not be looked up, got %v", found)
	}
}

// Two Control Planes on one database count at the same moment. Each takes the
// rows in the order of their ids: one that waits for the lowest id holds none of
// the others, so the two can never wait for each other.
func TestPostgresFinalStatementWindowsAreTakenInOneOrder(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE workloads SET state='STOPPED', updated_at=now() WHERE workload_id=$1`, f.workloadID)
	ids := []string{f.workloadID}
	for range 20 {
		id := uuid.NewString()
		exec(`INSERT INTO workloads SELECT (jsonb_populate_record(w, jsonb_build_object('workload_id', $2::text, 'request_id', $3::text, 'lease_id', null))).*
			FROM workloads w WHERE w.workload_id=$1`, f.workloadID, id, uuid.NewString())
		ids = append(ids, id)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM workloads WHERE workload_id = ANY($1::uuid[])`, ids[1:])
	})
	repository := NewPostgresRepository(f.pool)
	if err := repository.CountFinalStatementWindows(ctx, time.Minute); err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)

	holder, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM final_statement_windows WHERE workload_id=$1 FOR UPDATE`, ids[0]); err != nil {
		t.Fatal(err)
	}
	counted := make(chan error, 1)
	go func() { counted <- repository.CountFinalStatementWindows(ctx, time.Minute) }()
	deadline := time.Now().Add(10 * time.Second)
	for waiting := false; !waiting; time.Sleep(20 * time.Millisecond) {
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE wait_event_type='Lock' AND query LIKE '%INSERT INTO final_statement_windows%' AND pid <> pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the count never waited for the held row")
		}
	}
	var free int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM final_statement_windows
		WHERE workload_id = ANY($1::uuid[]) FOR UPDATE SKIP LOCKED) free`, ids).Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != len(ids)-1 {
		t.Fatalf("the waiting count holds %d other rows", len(ids)-1-free)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-counted; err != nil {
		t.Fatal(err)
	}
}

// The hour of asking is time during which the Control Plane could accept the
// statement: a chain it cannot read, a rotation that is not settled and its own
// absence stop the clock. The end of the whole window does not move.
func TestPostgresFinalStatementWindowCountsOnlyTimeItCouldBeAccepted(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	keyinforce.SetMaxAge(5 * time.Minute)
	t.Cleanup(func() { keyinforce.SetMaxAge(0) })
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const step = 10 * time.Minute
	// pass moves the stop and the last count into the past, then counts with a
	// new repository, as a Control Plane that was restarted does.
	pass := func(d time.Duration) {
		t.Helper()
		exec(`UPDATE workloads SET updated_at = updated_at - make_interval(secs => $2) WHERE workload_id=$1`, f.workloadID, d.Seconds())
		exec(`UPDATE final_statement_windows SET stopped_at = stopped_at - make_interval(secs => $2),
			counted_at = counted_at - make_interval(secs => $2) WHERE workload_id=$1`, f.workloadID, d.Seconds())
		if err := NewPostgresRepository(f.pool).CountFinalStatementWindows(ctx, step); err != nil {
			t.Fatalf("CountFinalStatementWindows: %v", err)
		}
	}
	asked := func() bool {
		t.Helper()
		repository := NewPostgresRepository(f.pool)
		listed, err := repository.ListFinalStatementWorkloads(ctx, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		found, err := repository.LookupWorkloads(ctx, []string{f.workloadID})
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != len(found) {
			t.Fatalf("the list has %d workloads and the lookup %d", len(listed), len(found))
		}
		return len(listed) == 1
	}
	open := func() int64 {
		t.Helper()
		var seconds int64
		if err := f.pool.QueryRow(ctx, `SELECT open_seconds FROM final_statement_windows WHERE workload_id=$1`, f.workloadID).Scan(&seconds); err != nil {
			t.Fatal(err)
		}
		return seconds
	}
	provider := func(pending, unknown bool, readAgo time.Duration) {
		t.Helper()
		exec(`UPDATE providers SET composite_key_pending=$2, key_in_force_unknown=$3,
			key_checked_at=now()-make_interval(secs => $4) WHERE provider_id=$1`, f.providerID, pending, unknown, readAgo.Seconds())
	}
	near := func(want int64) {
		t.Helper()
		if got := open(); got < want || got > want+30 {
			t.Fatalf("open for %d s, want about %d", got, want)
		}
	}

	provider(false, false, 0)
	exec(`UPDATE workloads SET state='STOPPED', updated_at=now() WHERE workload_id=$1`, f.workloadID)
	for range 5 {
		pass(5 * time.Minute)
	}
	near(25 * 60)

	// Three hours refused, for each of the three reasons in turn.
	for _, refused := range []func(){
		func() { provider(false, false, time.Hour) },
		func() { provider(true, false, 0) },
		func() { provider(false, true, 0) },
	} {
		refused()
		for range 12 {
			pass(5 * time.Minute)
		}
	}
	near(25 * 60)
	if !asked() {
		t.Fatal("the statement must still be asked for after three hours of refusals")
	}

	// The Control Plane itself was off for four hours: one step counts, not four hours.
	provider(false, false, 0)
	pass(4 * time.Hour)
	near(35 * 60)

	for range 4 {
		pass(5 * time.Minute)
	}
	if !asked() {
		t.Fatal("asked for 55 minutes only: the hour is not over")
	}
	pass(5 * time.Minute)
	if asked() {
		t.Fatal("the hour is over: the statement must not be asked for any more")
	}

	// It runs again and stops again: a new hour.
	exec(`UPDATE workloads SET updated_at=now() WHERE workload_id=$1`, f.workloadID)
	pass(time.Minute)
	if near(60); !asked() {
		t.Fatal("a later stop has its own hour")
	}
	// Refused without end: the window still closes, before an escrow can be refunded.
	provider(true, false, 0)
	pass(22 * time.Hour)
	if !asked() {
		t.Fatal("22 hours after the stop the window is still open")
	}
	pass(time.Hour)
	if asked() {
		t.Fatal("23 hours after the stop nothing is asked for")
	}
}

// MU5 on Postgres: the first accepted statement of a workload created before
// the epoch is not priced, and the next one, whose counters start at an
// in-epoch period end, is priced.
func TestPostgresDoesNotBillPreEpochCountersOfAnOlderWorkload(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	if _, err := f.pool.Exec(ctx, `UPDATE workloads SET created_at = $2 WHERE workload_id = $1`,
		f.workloadID, f.now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})

	first, err := f.service.RecordUsage(ctx, f.providerID, f.signedResponse(1, uint64(f.now.Unix())))
	if err != nil || first.Outcome != OutcomeAccepted {
		t.Fatalf("first statement: outcome=%v err=%v", first.Outcome, err)
	}
	if first.TotalAmount != 0 {
		t.Fatalf("first statement billed %d, want 0", first.TotalAmount)
	}

	f.service.now = func() time.Time { return f.now.Add(10 * time.Second) }
	second := f.signedResponse(2, uint64(f.now.Unix())+10)
	second.Summary.CpuCoreSeconds += 100
	second.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, second.Summary))
	next, err := f.service.RecordUsage(ctx, f.providerID, second)
	if err != nil || next.Outcome != OutcomeAccepted {
		t.Fatalf("second statement: outcome=%v err=%v", next.Outcome, err)
	}
	if next.TotalAmount != 100 {
		t.Fatalf("second statement billed %d, want 100", next.TotalAmount)
	}
}

// MU4 on Postgres: a repeat with equal totals is "unchanged" and writes no
// evidence row, the cursor does not move, and a later statement that moves a
// total is accepted. With no epoch set, a stored statement writes no invoice
// line, and an exact retry of a stored zero-charge statement still answers
// duplicate.
func TestPostgresUnchangedStatementsAreNotStored(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	count := func(table string) int {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE workload_id = $1", f.workloadID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	firstResponse := f.signedResponse(1, uint64(f.now.Unix()))
	first, err := f.service.RecordUsage(ctx, f.providerID, firstResponse)
	if err != nil || first.Outcome != OutcomeAccepted {
		t.Fatalf("first: outcome=%v err=%v", first.Outcome, err)
	}
	if first.InvoiceLineID != "" || count("invoice_lines") != 0 {
		t.Fatalf("a zero charge (no epoch) must write no invoice line")
	}

	repeat := f.signedResponse(2, uint64(f.now.Unix())+60)
	got, err := f.service.RecordUsage(ctx, f.providerID, repeat)
	if err != nil || got.Outcome != OutcomeUnchanged {
		t.Fatalf("repeat: outcome=%v err=%v, want unchanged", got.Outcome, err)
	}
	if count("metering_evidence") != 1 {
		t.Fatalf("an unchanged statement must not add an evidence row")
	}
	if count("metering_evidence_rejections") != 0 {
		t.Fatalf("an unchanged statement must not be a rejection")
	}

	moved := f.signedResponse(2, uint64(f.now.Unix())+120)
	moved.Summary.CpuCoreSeconds += 7
	moved.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, moved.Summary))
	next, err := f.service.RecordUsage(ctx, f.providerID, moved)
	if err != nil || next.Outcome != OutcomeAccepted {
		t.Fatalf("a moved total after an unchanged statement: outcome=%v err=%v", next.Outcome, err)
	}

	// An exact retry of the stored first statement answers duplicate, even
	// though it has no invoice line.
	retry, err := f.service.RecordUsage(ctx, f.providerID, firstResponse)
	if err != nil || retry.Outcome != OutcomeDuplicate || retry.EvidenceID == "" {
		t.Fatalf("exact retry of a zero-charge statement: outcome=%v err=%v, want duplicate", retry.Outcome, err)
	}
}

// The limit at the database boundary: the signed totals are stored as they are,
// and the billed counters stay within the reservation over time.
func TestPostgresBillsWithinTheReservation(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	f.service.WithEpoch(Epoch{Set: true, Start: f.now.Add(-time.Hour)})
	// The workload was created 1800 s ago and reserves half a core.
	if _, err := f.pool.Exec(ctx, `UPDATE workloads SET reserved_cpu_millicores = 500 WHERE workload_id = $1`, f.workloadID); err != nil {
		t.Fatal(err)
	}
	submit := func(sequence, cpu uint64, at time.Time) string {
		t.Helper()
		f.service.now = func() time.Time { return at }
		response := f.signedResponse(sequence, uint64(at.Unix()))
		response.Summary.CpuCoreSeconds = cpu
		response.Signature = ed25519.Sign(f.privateKey, signedBytes([32]byte{}, response.Summary))
		result, err := f.service.RecordUsage(ctx, f.providerID, response)
		if err != nil || result.Outcome != OutcomeAccepted {
			t.Fatalf("RecordUsage: %v, %s", err, result.Outcome)
		}
		return result.EvidenceID
	}
	stored := func(evidenceID string) (added, signed int64) {
		t.Helper()
		if err := f.pool.QueryRow(ctx, `SELECT cpu_core_seconds, total_cpu_core_seconds FROM metering_evidence WHERE evidence_id = $1`, evidenceID).Scan(&added, &signed); err != nil {
			t.Fatal(err)
		}
		return added, signed
	}

	if added, signed := stored(submit(1, 1_000, f.now)); added != 900 || signed != 1_000 {
		t.Fatalf("stored added=%d signed=%d, want 900 and 1000", added, signed)
	}
	if added, signed := stored(submit(2, 1_001, f.now.Add(100*time.Second))); added != 50 || signed != 1_001 {
		t.Fatalf("stored added=%d signed=%d, want 50 and 1001", added, signed)
	}
}

// eventKey signs event log entries, as the Control Plane or a provider does.
type eventKey struct{ private ed25519.PrivateKey }

func newEventKey(t *testing.T) eventKey {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return eventKey{private}
}

func (k eventKey) PublicKey() [32]byte { return [32]byte(k.private.Public().(ed25519.PublicKey)) }

func (k eventKey) Sign(payload []byte) [64]byte { return [64]byte(ed25519.Sign(k.private, payload)) }

// A run is read from the entries the Control Plane signed. Entries that others
// signed, stored in the same chain, move neither its start nor its end.
func TestPostgresReadsTheRunsFromTheControlPlanesEntries(t *testing.T) {
	ctx, f := newPostgresFixture(t)
	controlPlane, other := newEventKey(t), newEventKey(t)
	repository := NewPostgresRepository(f.pool).WithLifecycleSigners(controlPlane.PublicKey())
	events := eventlog.NewPostgresRepository(f.pool)
	record := func(signer eventKey, eventType string, at time.Time) {
		t.Helper()
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		entry, err := events.AppendControlPlaneSigned(ctx, tx, signer, eventlog.SubjectWorkloadLifecycle, []byte(f.workloadID), eventType, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE event_log SET recorded_at = $2 WHERE event_id = $1`, entry.EventID[:], at); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	read := func() []Run {
		t.Helper()
		ref, err := repository.Workload(ctx, f.workloadID)
		if err != nil {
			t.Fatal(err)
		}
		for i := range ref.Runs {
			ref.Runs[i].From = ref.Runs[i].From.UTC()
			if !ref.Runs[i].To.IsZero() {
				ref.Runs[i].To = ref.Runs[i].To.UTC()
			}
		}
		return ref.Runs
	}

	record(controlPlane, "DEPLOYING", f.now)
	record(controlPlane, "RUNNING", f.now.Add(time.Minute))
	record(controlPlane, "STOPPED", f.now.Add(2*time.Minute))
	if _, err := f.pool.Exec(ctx, `UPDATE workloads SET state = 'STOPPED', updated_at = $2, stop_requested_at = $2 WHERE workload_id = $1`, f.workloadID, f.now.Add(9*time.Minute)); err != nil {
		t.Fatal(err)
	}
	want := []Run{{From: f.now, To: f.now.Add(2 * time.Minute)}}
	if got := read(); !reflect.DeepEqual(got, want) {
		t.Fatalf("runs = %v, want %v", got, want)
	}
	record(other, "RUNNING", f.now.Add(time.Hour))
	record(other, "STOPPED", f.now.Add(2*time.Hour))
	if got := read(); !reflect.DeepEqual(got, want) {
		t.Fatalf("runs after entries that others signed = %v, want %v", got, want)
	}
	ref, err := repository.Workload(ctx, f.workloadID)
	if err != nil || !ref.StopRequestedAt.Equal(f.now.Add(9*time.Minute)) {
		t.Fatalf("stop requested at %v (%v), want the row's", ref.StopRequestedAt, err)
	}
}
