package blockchainbridge

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/migrations"
)

// newSettlementTestPool isolates each test run into its own schema
// against OPENINFRA_TEST_DATABASE_URL -- the same convention every other
// Postgres-backed package's tests use (internal/metering's
// newMeteringTestPool is the direct precedent).
func newSettlementTestPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	databaseURL := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "settlement_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

// settlementFixture seeds the rows an escrow_settlements row needs behind
// it: a provider, an owner, a workload, and one archived evidence row.
type settlementFixture struct {
	pool       *pgxpool.Pool
	providerID string
	workloadID string
	evidenceID string
}

func newSettlementFixture(t *testing.T) (context.Context, *settlementFixture) {
	t.Helper()
	ctx, pool := newSettlementTestPool(t)

	providerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, agent_endpoint, capabilities, status, registered_at)
		VALUES ($1, decode(repeat('41', 32), 'hex'), '1', '0.1.0', '', $2, 0, now())`,
		providerID, []byte("{}")); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	ownerID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO users (user_id, display_name) VALUES ($1, 'settlement-test-owner')`, ownerID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	workloadID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id)
		VALUES ($1,$2,$3,$4,$5,'test-image','RUNNING',$6,42,'container-1')`,
		workloadID, uuid.NewString(), ownerID, bytes.Repeat([]byte{0x01}, 32), []byte("definition"), providerID); err != nil {
		t.Fatalf("seed workload: %v", err)
	}
	evidenceID := uuid.NewString()
	if _, err := pool.Exec(ctx, `
		INSERT INTO metering_evidence (
			evidence_id, provider_id, workload_id, lease_id, sequence, period_start, period_end,
			metering_schema_version, cpu_core_seconds, ram_mb_seconds, storage_gb_seconds,
			network_egress_mb, network_ingress_mb, gpu_seconds, signature, evidence_hash,
			total_cpu_core_seconds, total_ram_mb_seconds, total_storage_gb_seconds,
			total_network_egress_mb, total_network_ingress_mb
		) VALUES ($1,$2,$3,42,1, now() - interval '1 hour', now(), 1, 10, 20, 30, 5, 5, 0,
		          decode(repeat('5a', 64), 'hex'), decode(repeat('ab', 32), 'hex'),
		          100, 200, 300, 50, 60)`,
		evidenceID, providerID, workloadID); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	return ctx, &settlementFixture{pool: pool, providerID: providerID, workloadID: workloadID, evidenceID: evidenceID}
}

// seedSettlement inserts one escrow_settlements row directly (the
// metering package's own tests cover the acceptance-path enqueue; these
// tests exercise the relay's store surface against pre-existing rows).
func (f *settlementFixture) seedSettlement(t *testing.T, leaseID, sequence int64, kind, status string, attempts int, updatedAtAgo time.Duration) string {
	t.Helper()
	settlementID := uuid.NewString()
	if _, err := f.pool.Exec(context.Background(), `
		INSERT INTO escrow_settlements (
			settlement_id, lease_id, sequence, evidence_id, kind, period_start, period_end,
			charge_total, status, attempts, updated_at
		) VALUES ($1,$2,$3,$4,$5, now() - interval '1 hour', now(), 100, $6, $7, now() - $8::interval)`,
		settlementID, leaseID, sequence, f.evidenceID, kind, status, attempts, updatedAtAgo.String()); err != nil {
		t.Fatalf("seed settlement: %v", err)
	}
	return settlementID
}

func (f *settlementFixture) settlement(t *testing.T, settlementID string) EscrowSettlement {
	t.Helper()
	var settlement EscrowSettlement
	var createdAt, updatedAt time.Time
	err := f.pool.QueryRow(context.Background(), `SELECT `+settlementColumns+` FROM escrow_settlements WHERE settlement_id = $1`, settlementID).
		Scan(&settlement.SettlementID, &settlement.LeaseID, &settlement.Sequence, &settlement.EvidenceID,
			&settlement.Kind, &settlement.PeriodStart, &settlement.PeriodEnd, &settlement.ChargeTotal,
			&settlement.OnchainStart, &settlement.OnchainEnd, &settlement.Status, &settlement.TxHash,
			&settlement.BlockNumber, &settlement.BlockHash, &settlement.Attempts, &settlement.LastError,
			&createdAt, &updatedAt)
	if err != nil {
		t.Fatalf("read settlement %s: %v", settlementID, err)
	}
	return settlement
}

// TestClaimQueuedIsExclusiveBetweenWorkers is design §3.4 layer 2's
// database-level guarantee: two relay workers (here: two concurrent
// claims on one pool, standing in for two Control Plane instances) can
// never claim the same row -- FOR UPDATE SKIP LOCKED hands the row to
// exactly one of them.
func TestClaimQueuedIsExclusiveBetweenWorkers(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusQueued, 0, 0)

	store := &settlementStore{pool: f.pool}
	var wg sync.WaitGroup
	results := make([][]claimedSettlement, 2)
	for worker := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, err := store.claimQueued(ctx, 1, time.Minute)
			if err != nil {
				t.Errorf("worker %d claim: %v", worker, err)
				return
			}
			results[worker] = claimed
		}()
	}
	wg.Wait()

	claimedCount := 0
	claimedBy := -1
	for worker, result := range results {
		claimedCount += len(result)
		if len(result) > 0 {
			claimedBy = worker
		}
	}
	if claimedCount != 1 {
		t.Fatalf("two workers claimed %d rows for one queued settlement, want exactly 1", claimedCount)
	}
	winner := results[claimedBy][0]
	if winner.Settlement.Status != settlementStatusSubmitting {
		t.Fatalf("claimed row status = %s, want submitting", winner.Settlement.Status)
	}
	if winner.Settlement.Attempts != 1 {
		t.Fatalf("claimed row attempts = %d, want 1 (claim bumps)", winner.Settlement.Attempts)
	}
	if len(winner.Evidence.Signature) != 64 {
		t.Fatalf("claimed row evidence signature length = %d, want 64", len(winner.Evidence.Signature))
	}
}

// TestClaimQueuedHoldsTheClosingRowBehindEarlierPeriods: the closing
// settlement ends the escrow, so it is not claimable while an earlier
// period of the same lease is still queued or in flight.
func TestClaimQueuedHoldsTheClosingRowBehindEarlierPeriods(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	earlier := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusQueued, 0, 0)
	closing := f.seedSettlement(t, 42, 2, settlementKindTerminal, settlementStatusQueued, 0, 0)
	store := &settlementStore{pool: f.pool}

	for _, step := range []string{"earlier queued", "earlier submitting"} {
		claimed, err := store.claimQueued(ctx, 4, time.Minute)
		if err != nil {
			t.Fatalf("%s: claim: %v", step, err)
		}
		for _, row := range claimed {
			if row.Settlement.SettlementID == closing {
				t.Fatalf("%s: closing row claimed too early", step)
			}
		}
	}

	if err := store.setStatus(ctx, earlier, settlementStatusFinalized, ""); err != nil {
		t.Fatalf("finalize earlier row: %v", err)
	}
	claimed, err := store.claimQueued(ctx, 4, time.Minute)
	if err != nil {
		t.Fatalf("claim after finalization: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Settlement.SettlementID != closing {
		t.Fatalf("claimed %+v, want exactly the closing row", claimed)
	}
}

func TestClaimQueuedReturnsEvidenceWithRow(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	settlementID := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusQueued, 0, 0)

	store := &settlementStore{pool: f.pool}
	claimed, err := store.claimQueued(ctx, 4, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Settlement.SettlementID != settlementID {
		t.Fatalf("claimed %+v, want exactly the seeded settlement", claimed)
	}
	if claimed[0].Evidence.LeaseID != 42 || claimed[0].Evidence.Sequence != 1 {
		t.Fatalf("evidence join mismatch: %+v", claimed[0].Evidence)
	}
	// The call on chain carries the signed totals, not what the row added.
	evidence := claimed[0].Evidence
	if evidence.CPUCoreSeconds != 100 || evidence.RAMMBSeconds != 200 || evidence.StorageGBSeconds != 300 ||
		evidence.NetworkEgressMB != 50 || evidence.NetworkIngressMB != 60 {
		t.Fatalf("evidence counters = %+v, want the signed totals", evidence)
	}
	stored := f.settlement(t, settlementID)
	if stored.Status != settlementStatusSubmitting || stored.Attempts != 1 {
		t.Fatalf("stored row = %+v, want submitting/attempts=1", stored)
	}
}

func TestClaimQueuedRespectsBackoffForPreviouslyClaimedRows(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	fresh := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusQueued, 0, time.Hour)
	recentlyTouched := f.seedSettlement(t, 42, 2, settlementKindStream, settlementStatusQueued, 1, 0)

	store := &settlementStore{pool: f.pool}
	claimed, err := store.claimQueued(ctx, 10, 10*time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Settlement.SettlementID != fresh {
		t.Fatalf("claimed %+v; the attempts>0 row touched moments ago must respect the backoff floor", claimed)
	}
	stored := f.settlement(t, recentlyTouched)
	if stored.Status != settlementStatusQueued || stored.Attempts != 1 {
		t.Fatalf("backed-off row = %+v, want untouched queued/attempts=1", stored)
	}
}

func TestSettlementTransitionsAreGuardedBySubmittingStatus(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	settlementID := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusSubmitting, 1, 0)

	store := &settlementStore{pool: f.pool}
	if err := store.setStatus(ctx, settlementID, settlementStatusFinalized, "done"); err != nil {
		t.Fatalf("setStatus from submitting: %v", err)
	}
	// A second transition from a status that is no longer submitting must
	// report the row as lost, not silently overwrite a decision another
	// owner made.
	if err := store.setStatus(ctx, settlementID, settlementStatusSuperseded, "too late"); err == nil {
		t.Fatal("setStatus applied to a row that is no longer submitting")
	}
	if err := store.requeue(ctx, settlementID, "too late"); err == nil {
		t.Fatal("requeue applied to a row that is no longer submitting")
	}
	stored := f.settlement(t, settlementID)
	if stored.Status != settlementStatusFinalized {
		t.Fatalf("row status = %s, want the first decision (finalized) to stand", stored.Status)
	}
}

func TestHoldQueuedUndoesTheAttemptIncrement(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	settlementID := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusSubmitting, 1, 0)

	store := &settlementStore{pool: f.pool}
	if err := store.holdQueued(ctx, settlementID, "disputed"); err != nil {
		t.Fatalf("holdQueued: %v", err)
	}
	stored := f.settlement(t, settlementID)
	if stored.Status != settlementStatusQueued {
		t.Fatalf("held row status = %s, want queued", stored.Status)
	}
	if stored.Attempts != 1 {
		t.Fatalf("held row attempts = %d, want 1 (the hold undoes this claim's increment and keeps the earlier attempt)", stored.Attempts)
	}
}

func TestHoldQueuedKeepsTheCountAndTheBackoffFloor(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	settlementID := f.seedSettlement(t, 43, 1, settlementKindStream, settlementStatusSubmitting, 3, 0)

	store := &settlementStore{pool: f.pool}
	if err := store.holdQueued(ctx, settlementID, "disputed"); err != nil {
		t.Fatalf("holdQueued: %v", err)
	}
	stored := f.settlement(t, settlementID)
	if stored.Attempts != 2 {
		t.Fatalf("held row attempts = %d, want 2 (never reset to zero)", stored.Attempts)
	}
	claimed, err := store.claimQueued(ctx, 10, time.Hour)
	if err != nil {
		t.Fatalf("claimQueued: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("a held row was re-claimed inside the backoff floor (%d claimed)", len(claimed))
	}
}

func TestRequeueStaleSubmittingSweepsOnlyStaleRows(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	stale := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusSubmitting, 1, time.Hour)
	live := f.seedSettlement(t, 42, 2, settlementKindStream, settlementStatusSubmitting, 1, 0)

	store := &settlementStore{pool: f.pool}
	requeued, err := store.requeueStaleSubmitting(ctx, 10*time.Minute)
	if err != nil {
		t.Fatalf("requeueStaleSubmitting: %v", err)
	}
	if requeued != 1 {
		t.Fatalf("requeued %d rows, want 1 (only the stale one)", requeued)
	}
	if stored := f.settlement(t, stale); stored.Status != settlementStatusQueued {
		t.Fatalf("stale row status = %s, want queued", stored.Status)
	}
	if stored := f.settlement(t, live); stored.Status != settlementStatusSubmitting {
		t.Fatalf("live row status = %s, want submitting (a heartbeating worker must never be swept)", stored.Status)
	}
}

func TestRecordConversionAndInclusion(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	settlementID := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusSubmitting, 1, 0)

	store := &settlementStore{pool: f.pool}
	if err := store.recordConversion(ctx, settlementID, 100, 200); err != nil {
		t.Fatalf("recordConversion: %v", err)
	}
	txHash := []byte(strings.Repeat("\x01", 32))
	blockHash := []byte(strings.Repeat("\x02", 32))
	if err := store.recordInclusion(ctx, settlementID, txHash, 777, blockHash); err != nil {
		t.Fatalf("recordInclusion: %v", err)
	}
	stored := f.settlement(t, settlementID)
	if stored.OnchainStart == nil || *stored.OnchainStart != 100 || stored.OnchainEnd == nil || *stored.OnchainEnd != 200 {
		t.Fatalf("conversion columns = %v/%v, want 100/200", stored.OnchainStart, stored.OnchainEnd)
	}
	if stored.BlockNumber == nil || *stored.BlockNumber != 777 {
		t.Fatalf("block_number = %v, want 777", stored.BlockNumber)
	}
	if string(stored.TxHash) != string(txHash) || string(stored.BlockHash) != string(blockHash) {
		t.Fatal("tx_hash/block_hash not persisted")
	}
	if stored.Status != settlementStatusSubmitting {
		t.Fatalf("status = %s, want submitting (inclusion is not finality)", stored.Status)
	}
}

// A later sequence of a lease must not overtake an earlier one that is still
// queued (in its backoff) or submitting: the chain applies evidence in
// sequence order, so an earlier period claimed later would never be paid.
func TestClaimQueuedHoldsALaterSequenceBehindAnEarlierOne(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	first := f.seedSettlement(t, 42, 1, settlementKindStream, settlementStatusQueued, 1, 0)
	f.seedSettlement(t, 42, 2, settlementKindStream, settlementStatusQueued, 0, 0)
	store := &settlementStore{pool: f.pool}

	claimed, err := store.claimQueued(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("claimed %d rows while sequence 1 waits out its backoff, want 0", len(claimed))
	}

	if _, err := f.pool.Exec(ctx,
		`UPDATE escrow_settlements SET updated_at = now() - interval '2 minutes' WHERE settlement_id = $1`, first); err != nil {
		t.Fatalf("age sequence 1: %v", err)
	}
	claimed, err = store.claimQueued(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Settlement.Sequence != 1 {
		t.Fatalf("claimed %+v, want only sequence 1", claimed)
	}

	claimed, err = store.claimQueued(ctx, 10, time.Minute)
	if err != nil {
		t.Fatalf("claim while sequence 1 is submitting: %v", err)
	}
	if len(claimed) != 0 {
		t.Fatalf("claimed sequence %d while sequence 1 is submitting, want none", claimed[0].Settlement.Sequence)
	}
}

// The claim floor carries jitter of up to half the backoff, so retries from
// several rows spread over a window instead of coming due together.
func TestClaimQueuedJitterSpreadsRetriesPastTheFloor(t *testing.T) {
	ctx, f := newSettlementFixture(t)
	store := &settlementStore{pool: f.pool}
	backoff := time.Hour

	pastEveryFloor := f.seedSettlement(t, 60, 1, settlementKindStream, settlementStatusQueued, 1, 2*time.Hour)
	insideFloor := f.seedSettlement(t, 61, 1, settlementKindStream, settlementStatusQueued, 1, 30*time.Minute)
	var window []string
	for i := 0; i < 40; i++ {
		window = append(window, f.seedSettlement(t, int64(100+i), 1, settlementKindStream, settlementStatusQueued, 1, time.Hour+15*time.Minute))
	}

	if _, err := store.claimQueued(ctx, 100, backoff); err != nil {
		t.Fatalf("claimQueued: %v", err)
	}
	if got := f.settlement(t, pastEveryFloor).Status; got != settlementStatusSubmitting {
		t.Fatalf("a row past the largest possible floor is %s, want submitting", got)
	}
	if got := f.settlement(t, insideFloor).Status; got != settlementStatusQueued {
		t.Fatalf("a row inside the plain floor is %s, want queued", got)
	}
	claimed := 0
	for _, id := range window {
		if f.settlement(t, id).Status == settlementStatusSubmitting {
			claimed++
		}
	}
	// Each row in the window is due with probability 1/2 (jitter is uniform over
	// [0, backoff/2)). Forty rows all due, or none due, would mean no jitter.
	if claimed == 0 || claimed == len(window) {
		t.Fatalf("claimed %d of %d rows in the jitter window; retries are not spread", claimed, len(window))
	}
}
