package workloadapi_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/workloadapi"
)

// eventlogFakeSigner is the in-memory eventlog.Signer the dual-write
// tests need: blockchainbridge.Registrar's real Sign/PublicKey have this
// exact shape (the blockchainbridge test pins the interface
// implementation), but wiring a real Registrar here would drag a chain
// client into a storage-layer test for no added coverage.
type eventlogFakeSigner struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newEventlogFakeSigner(t *testing.T) eventlogFakeSigner {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return eventlogFakeSigner{public: public, private: private}
}

func (s eventlogFakeSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.public)
	return key
}

func (s eventlogFakeSigner) Sign(payload []byte) [64]byte {
	var signature [64]byte
	copy(signature[:], ed25519.Sign(s.private, payload))
	return signature
}

func readEventTypes(t *testing.T, ctx context.Context, repository *eventlog.PostgresRepository, workloadID string) []string {
	t.Helper()
	entries, err := repository.ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 0, 100)
	if err != nil {
		t.Fatalf("ExportSubject: %v", err)
	}
	types := make([]string, 0, len(entries))
	for _, entry := range entries {
		types = append(types, entry.EventType)
	}
	return types
}

func readEntries(t *testing.T, ctx context.Context, repository *eventlog.PostgresRepository, workloadID string) []eventlog.Entry {
	t.Helper()
	entries, err := repository.ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 0, 100)
	if err != nil {
		t.Fatalf("ExportSubject: %v", err)
	}
	return entries
}

// TestDualWriteRecordsTheFullLifecycleAndATerminalSnapshot is B1's core
// test (PR #203 review): the dual-write path -- SetEventLog enabled, every
// transition appending inside the same transaction as the workloads UPDATE
// -- had zero coverage before this file. It drives one workload through
// the complete orchestrator lifecycle (REQUESTED -> SCHEDULING ->
// LEASE_PENDING -> LEASED -> DEPLOYING -> RUNNING -> STOPPING -> STOPPED),
// re-claiming exactly where each transition clears the worker claim, and
// asserts:
//
//   - one event_log row per transition, in order, plus ADR-039 §8's
//     terminal SNAPSHOT (B4's emission, exercised end to end here);
//   - the chain verifies with the shipped verifier (VerifyChain), so the
//     rows a witness would receive are actually verifiable;
//   - the chain anchor appears exactly from LEASED onward (ADR-039 §5's
//     named pre-lease gap), carrying the lease id and block hash
//     MarkLeased persisted;
//   - the SNAPSHOT payload is the row's post-transition projected state.
func TestDualWriteRecordsTheFullLifecycleAndATerminalSnapshot(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	ownerID := insertOwner(t, ctx, pool)
	insertProvider(t, ctx, pool, "provider-a")
	workloadID := uuid.NewString()
	requestID := uuid.NewString()
	image := "example.invalid/image@sha256:" + strings.Repeat("a", 64)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
		VALUES ($1,$2,$3,$4,$5,$6,'REQUESTED',$7,$8,$9)`,
		workloadID, requestID, ownerID, make([]byte, 32), []byte{1}, image, 1000, 512, 10); err != nil {
		t.Fatal(err)
	}

	claim := func(worker string) workloadapi.Workload {
		t.Helper()
		item, err := repository.ClaimNext(ctx, worker, time.Minute)
		if err != nil {
			t.Fatalf("ClaimNext(%s): %v", worker, err)
		}
		if item.WorkloadID != workloadID {
			t.Fatalf("ClaimNext(%s) claimed %q, want %q", worker, item.WorkloadID, workloadID)
		}
		return item
	}
	blockHash := [32]byte{9, 9, 9, 9}

	item := claim("w1")
	if err := repository.BeginScheduling(ctx, item); err != nil {
		t.Fatalf("BeginScheduling: %v", err)
	}
	item = claim("w2")
	leaseID, err := repository.AssignLease(ctx, item, "provider-a", [32]byte{7}, workloadapi.ProviderCapacity{
		TotalCPUMillicores: 8000, TotalRAMMB: 4096, TotalStorageGB: 100,
	})
	if err != nil {
		t.Fatalf("AssignLease: %v", err)
	}
	item = claim("w3")
	if err := repository.MarkLeased(ctx, item, leaseID, blockHash); err != nil {
		t.Fatalf("MarkLeased: %v", err)
	}
	item = claim("w4")
	if err := repository.MarkDeploying(ctx, item, leaseID); err != nil {
		t.Fatalf("MarkDeploying: %v", err)
	}
	item = claim("w5")
	if err := repository.MarkRunning(ctx, item, "container-xyz"); err != nil {
		t.Fatalf("MarkRunning: %v", err)
	}
	if _, err := repository.RequestStop(ctx, workloadID, uuid.NewString(), ownerID, time.Now()); err != nil {
		t.Fatalf("RequestStop: %v", err)
	}
	item = claim("w6")
	if err := repository.MarkStopped(ctx, item, leaseID); err != nil {
		t.Fatalf("MarkStopped: %v", err)
	}

	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	gotTypes := make([]string, 0, len(entries))
	for _, entry := range entries {
		gotTypes = append(gotTypes, entry.EventType)
	}
	wantTypes := []string{"SCHEDULING", "LEASE_PENDING", "LEASED", "DEPLOYING", "RUNNING", "STOPPED", "SNAPSHOT"}
	if len(gotTypes) != len(wantTypes) {
		t.Fatalf("event types = %v, want %v", gotTypes, wantTypes)
	}
	for i := range wantTypes {
		if gotTypes[i] != wantTypes[i] {
			t.Fatalf("event types = %v, want %v", gotTypes, wantTypes)
		}
	}

	// The rows a witness receives must verify with the shipped verifier.
	if err := eventlog.VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain over the dual-written log: %v", err)
	}

	// ADR-039 §5's anchor boundary: the first two events (pre-lease)
	// carry no anchor; LEASED onward carry the lease id and the block
	// hash MarkLeased persisted.
	for i, entry := range entries {
		wantAnchored := i >= 2
		if wantAnchored != (entry.ChainAnchor != nil) {
			t.Fatalf("event %d (%s): ChainAnchor = %v, want anchored=%v", i, entry.EventType, entry.ChainAnchor, wantAnchored)
		}
		if wantAnchored {
			if entry.ChainAnchor.LeaseID != leaseID {
				t.Fatalf("event %d (%s): anchor lease_id = %d, want %d", i, entry.EventType, entry.ChainAnchor.LeaseID, leaseID)
			}
			if entry.ChainAnchor.BlockHash != blockHash {
				t.Fatalf("event %d (%s): anchor block_hash = %x, want %x", i, entry.EventType, entry.ChainAnchor.BlockHash, blockHash)
			}
		}
	}

	// B4: the terminal SNAPSHOT carries the row's post-transition
	// projected state.
	snapshot := entries[len(entries)-1]
	if snapshot.EventType != "SNAPSHOT" {
		t.Fatalf("last event = %q, want SNAPSHOT", snapshot.EventType)
	}
	var projected struct {
		WorkloadID  string `json:"workload_id"`
		OwnerID     string `json:"owner_id"`
		State       string `json:"state"`
		Image       string `json:"image"`
		ProviderID  string `json:"provider_id"`
		LeaseID     string `json:"lease_id"`
		ContainerID string `json:"container_id"`
		ErrorCode   string `json:"error_code"`
		Version     int64  `json:"version"`
	}
	if err := json.Unmarshal(snapshot.Payload, &projected); err != nil {
		t.Fatalf("SNAPSHOT payload is not the documented JSON projection: %v", err)
	}
	if projected.WorkloadID != workloadID || projected.OwnerID != ownerID {
		t.Fatalf("SNAPSHOT identity = %q/%q, want %q/%q", projected.WorkloadID, projected.OwnerID, workloadID, ownerID)
	}
	if projected.State != "STOPPED" {
		t.Fatalf("SNAPSHOT state = %q, want STOPPED (the post-transition row, not the worker's pre-transition view)", projected.State)
	}
	if projected.ProviderID != "provider-a" || projected.ContainerID != "container-xyz" {
		t.Fatalf("SNAPSHOT placement = provider %q container %q, want provider-a/container-xyz", projected.ProviderID, projected.ContainerID)
	}
	if projected.LeaseID != formatLeaseID(leaseID) {
		t.Fatalf("SNAPSHOT lease_id = %q, want %q", projected.LeaseID, formatLeaseID(leaseID))
	}
	if projected.ErrorCode != "" {
		t.Fatalf("SNAPSHOT error_code = %q, want empty for a clean stop", projected.ErrorCode)
	}
	if projected.Version <= 0 {
		t.Fatalf("SNAPSHOT version = %d, want the post-transition version", projected.Version)
	}

	// B1's failure branch: a stale MarkStopped (the row already moved on)
	// must surface ErrConflict and -- because the event append shares the
	// transition's transaction -- must not leave a stray event behind.
	stale := item
	stale.Version = item.Version + 100
	if err := repository.MarkStopped(ctx, stale, leaseID); err != workloadapi.ErrConflict {
		t.Fatalf("stale MarkStopped = %v, want ErrConflict", err)
	}
	if after := readEntries(t, ctx, eventLogRepository, workloadID); len(after) != len(entries) {
		t.Fatalf("a conflicting MarkStopped appended events: %d -> %d, want no change", len(entries), len(after))
	}
}

// TestDualWriteDisabledLeavesTheEventLogEmpty is the B1 baseline the PR
// itself only argued for in prose: with SetEventLog never called, the
// pre-ADR-039 code path runs and event_log stays untouched -- the toggle's
// rollback guarantee, asserted rather than assumed.
func TestDualWriteDisabledLeavesTheEventLogEmpty(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool) // no SetEventLog

	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)
	if err := repository.MarkFailed(ctx, item, "NO_CAPACITY", "toggle-off path"); err != nil {
		t.Fatalf("MarkFailed: %v", err)
	}
	entries := readEntries(t, ctx, eventLogRepository, item.WorkloadID)
	if len(entries) != 0 {
		t.Fatalf("event_log has %d rows with the toggle off, want 0: %+v", len(entries), entries)
	}
}

// TestMarkFailedTerminalSnapshot is B4's FAILED-side emission: a workload
// that exhausts its retries lands in FAILED with the error recorded, and
// the same transaction appends the terminal SNAPSHOT carrying it.
func TestMarkFailedTerminalSnapshot(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	item := insertSchedulingWorkload(t, ctx, pool, 1000, 512, 10)
	if err := repository.MarkFailed(ctx, item, "NO_CAPACITY", "giving up after 10 attempts"); err != nil {
		t.Fatalf("MarkFailed: %v", err)
	}

	entries := readEntries(t, ctx, eventLogRepository, item.WorkloadID)
	if len(entries) != 2 || entries[0].EventType != "FAILED" || entries[1].EventType != "SNAPSHOT" {
		types := readEventTypes(t, ctx, eventLogRepository, item.WorkloadID)
		t.Fatalf("events = %v, want [FAILED SNAPSHOT]", types)
	}
	if err := eventlog.VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain over the FAILED lifecycle: %v", err)
	}
	var projected struct {
		State     string `json:"state"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(entries[1].Payload, &projected); err != nil {
		t.Fatalf("SNAPSHOT payload: %v", err)
	}
	if projected.State != "FAILED" || projected.ErrorCode != "NO_CAPACITY" {
		t.Fatalf("SNAPSHOT = %+v, want state=FAILED error_code=NO_CAPACITY", projected)
	}
}

func formatLeaseID(leaseID uint64) string {
	return strconv.FormatUint(leaseID, 10)
}

// requireEventTypes compares an exported log's event types, in sequence
// order, against exactly what the test expects.
func requireEventTypes(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event types = %v, want %v", got, want)
		}
	}
}

// requireAnchored asserts every entry carries ADR-039 §5's ChainAnchor for
// the given lease/block -- the reconciler's events get their anchor from
// the row itself (ReconcileFromAgent has no caller-supplied Workload), so
// this is what pins that the anchor read-back works.
func requireAnchored(t *testing.T, entries []eventlog.Entry, leaseID uint64, blockHash [32]byte) {
	t.Helper()
	for i, entry := range entries {
		if entry.ChainAnchor == nil || entry.ChainAnchor.LeaseID != leaseID || entry.ChainAnchor.BlockHash != blockHash {
			t.Fatalf("event %d (%s): ChainAnchor = %+v, want lease %d block %x", i, entry.EventType, entry.ChainAnchor, leaseID, blockHash)
		}
	}
}

// seedAnchoredReconcilable seeds a reconcilable workload via
// postgres_reconcile_test.go's insertReconcilableWorkload and stamps a
// finalized block hash onto its already-seeded lease, so every event the
// dual-write path produces for it carries a real chain anchor. Returns the
// workload id and its lease id.
func seedAnchoredReconcilable(t *testing.T, ctx context.Context, pool *pgxpool.Pool, provider, state string) (string, uint64) {
	t.Helper()
	workloadID := insertReconcilableWorkload(t, ctx, pool, provider, state)
	var leaseID uint64
	if err := pool.QueryRow(ctx, `SELECT lease_id FROM workloads WHERE workload_id=$1`, workloadID).Scan(&leaseID); err != nil {
		t.Fatal(err)
	}
	blockHash := [32]byte{4, 4, 4, 4}
	if _, err := pool.Exec(ctx, `UPDATE workloads SET lease_block_hash=$2 WHERE workload_id=$1`, workloadID, blockHash[:]); err != nil {
		t.Fatal(err)
	}
	return workloadID, leaseID
}

// TestDualWriteCoversReconcileFromAgentTransitions is issue #209's test:
// ADR-028 §4's heartbeat reconciliation was the one workload-lifecycle
// path that transitioned rows without appending any event_log entry, so a
// witness replaying the signed log never saw agent-reported transitions.
// With SetEventLog enabled, every applied reconcile now appends inside the
// same transaction -- including ADR-039 §8's terminal SNAPSHOT for
// STOPPED and FAILED -- and a no-op (wrong provider, or a replay after the
// precondition state already moved on) appends nothing at all.
func TestDualWriteCoversReconcileFromAgentTransitions(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	blockHash := [32]byte{4, 4, 4, 4}

	// W1: the forward path -- DEPLOYING -> RUNNING -> STOPPED, with the
	// duplicate-heartbeat no-ops a real Agent produces in between.
	w1, w1LeaseID := seedAnchoredReconcilable(t, ctx, pool, "provider-a", "DEPLOYING")
	applied, err := repository.ReconcileFromAgent(ctx, w1, "provider-a", []string{"DEPLOYING"}, "RUNNING", "container-new", "")
	if err != nil || !applied {
		t.Fatalf("reconcile DEPLOYING->RUNNING = (%v, %v), want (true, nil)", applied, err)
	}
	if applied, err := repository.ReconcileFromAgent(ctx, w1, "provider-b", []string{"DEPLOYING"}, "RUNNING", "container-new", ""); err != nil || applied {
		t.Fatalf("wrong-provider reconcile = (%v, %v), want (false, nil)", applied, err)
	}
	if applied, err := repository.ReconcileFromAgent(ctx, w1, "provider-a", []string{"DEPLOYING"}, "RUNNING", "container-new", ""); err != nil || applied {
		t.Fatalf("replayed reconcile = (%v, %v), want (false, nil)", applied, err)
	}
	requireEventTypes(t, readEventTypes(t, ctx, eventLogRepository, w1), "RUNNING")

	// The agent-reported stop: RUNNING is in the STOPPED phase's own
	// fromStates table (reconciliationTransition); STOPPED is terminal, so
	// the same transaction appends the SNAPSHOT.
	applied, err = repository.ReconcileFromAgent(ctx, w1, "provider-a", []string{"RUNNING", "DEPLOYING", "STOPPING"}, "STOPPED", "", "")
	if err != nil || !applied {
		t.Fatalf("reconcile RUNNING->STOPPED = (%v, %v), want (true, nil)", applied, err)
	}

	// W2: the FAILED path -- terminal, error recorded, SNAPSHOT carries it.
	w2, w2LeaseID := seedAnchoredReconcilable(t, ctx, pool, "provider-a", "RUNNING")
	applied, err = repository.ReconcileFromAgent(ctx, w2, "provider-a", []string{"DEPLOYING", "RUNNING"}, "FAILED", "", "AGENT_REPORTED_LOST")
	if err != nil || !applied {
		t.Fatalf("reconcile RUNNING->FAILED = (%v, %v), want (true, nil)", applied, err)
	}

	w1Entries := readEntries(t, ctx, eventLogRepository, w1)
	requireEventTypes(t, eventTypesOf(w1Entries), "RUNNING", "STOPPED", "SNAPSHOT")
	if err := eventlog.VerifyChain(w1Entries); err != nil {
		t.Fatalf("VerifyChain over the reconciled lifecycle: %v", err)
	}
	requireAnchored(t, w1Entries, w1LeaseID, blockHash)
	if string(w1Entries[0].Payload) != "container-new" {
		t.Fatalf("RUNNING payload = %q, want container-new (MarkRunning's convention)", w1Entries[0].Payload)
	}
	var w1Snapshot struct {
		State     string `json:"state"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(w1Entries[2].Payload, &w1Snapshot); err != nil {
		t.Fatalf("W1 SNAPSHOT payload: %v", err)
	}
	if w1Snapshot.State != "STOPPED" || w1Snapshot.ErrorCode != "" {
		t.Fatalf("W1 SNAPSHOT = %+v, want state=STOPPED with the error state cleared by the forward transition", w1Snapshot)
	}

	w2Entries := readEntries(t, ctx, eventLogRepository, w2)
	requireEventTypes(t, eventTypesOf(w2Entries), "FAILED", "SNAPSHOT")
	if err := eventlog.VerifyChain(w2Entries); err != nil {
		t.Fatalf("VerifyChain over the reconciled FAILED lifecycle: %v", err)
	}
	requireAnchored(t, w2Entries, w2LeaseID, blockHash)
	if string(w2Entries[0].Payload) != "AGENT_REPORTED_LOST" {
		t.Fatalf("FAILED payload = %q, want the error code (MarkFailed's code half)", w2Entries[0].Payload)
	}
	var w2Snapshot struct {
		State     string `json:"state"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(w2Entries[1].Payload, &w2Snapshot); err != nil {
		t.Fatalf("W2 SNAPSHOT payload: %v", err)
	}
	if w2Snapshot.State != "FAILED" || w2Snapshot.ErrorCode != "AGENT_REPORTED_LOST" {
		t.Fatalf("W2 SNAPSHOT = %+v, want state=FAILED error_code=AGENT_REPORTED_LOST", w2Snapshot)
	}
}

func eventTypesOf(entries []eventlog.Entry) []string {
	types := make([]string, 0, len(entries))
	for _, entry := range entries {
		types = append(types, entry.EventType)
	}
	return types
}

// waitForEventLogInsertWriters blocks until at least want transactions hold
// a granted RowExclusiveLock on schema's event_log table. Table locks are
// held for the whole transaction, so this count is exactly 1 (the racing
// writer) until the writer under test's own INSERT starts, then 2 -- and
// an INSERT only starts after that writer's own head() read, which is the
// one ordering the append-conflict test must guarantee. pg_locks needs no
// query-text visibility, so other packages' tests running concurrently
// against the same server (go test -p) cannot fake the signal: the lock is
// filtered to this test's own schema. done is the writer-under-test's
// result channel, checked every iteration so a writer that failed before
// reaching its INSERT fails the test immediately with that error instead
// of burning the deadline.
func waitForEventLogInsertWriters(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema string, want int, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("the writer under test returned before its INSERT could block on the racer: %v", err)
		default:
		}
		var granted int
		err := pool.QueryRow(ctx, `
			SELECT count(*)
			FROM pg_locks
			JOIN pg_class ON pg_class.oid = pg_locks.relation
			JOIN pg_namespace ON pg_namespace.oid = pg_class.relnamespace
			WHERE pg_locks.granted AND pg_locks.locktype = 'relation'
			  AND pg_locks.mode = 'RowExclusiveLock'
			  AND pg_class.relname = 'event_log'
			  AND pg_namespace.nspname = $1`, schema).Scan(&granted)
		if err != nil {
			t.Fatalf("pg_locks poll: %v", err)
		}
		if granted >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for both event_log INSERTs to hold the table's RowExclusiveLock -- the race never materialized")
}

// TestDualWriteAppendSequenceConflictSurfacesErrConflict is issue #216's
// test: workloadapi.appendEvent's eventlog.ErrConflict -> ErrConflict
// conversion had never been exercised. The suite's only ErrConflict case
// was the workload's own CAS (a stale MarkStopped), which fails before the
// append ever runs; a genuine sequence conflict -- two writers racing for
// the same next sequence on the append itself -- needs a second writer
// appending to the same subject between head()'s read and the INSERT. That
// cannot happen through the public API by design (the guarded UPDATE makes
// every transition single-writer-per-subject, ADR-039 §1), which is
// exactly why UNIQUE(subject, sequence) is the defense-in-depth backstop
// it is documented as. This test deliberately breaks that invariant the
// way a future buggy caller would:
//
//  1. a racing transaction appends the subject's sequence-1 event and
//     holds it uncommitted, keeping its unique-index entry open;
//  2. the writer under test (MarkDeploying) passes its guarded UPDATE,
//     reads head = 0 (the racer's row is invisible to it), and blocks
//     inside its INSERT on the racer's open entry;
//  3. the test commits the racer only once the writer is provably inside
//     its INSERT, so the writer deterministically loses the race: 23505 ->
//     eventlog.ErrConflict -> workloadapi.ErrConflict, its own transition
//     rolled back with it, and no stray event left behind.
func TestDualWriteAppendSequenceConflictSurfacesErrConflict(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	insertProvider(t, ctx, pool, "provider-a")
	workloadID, requestID := uuid.NewString(), uuid.NewString()
	image := "example.invalid/image@sha256:" + strings.Repeat("a", 64)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        provider_id, lease_id, container_id, reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
		VALUES ($1,$2,$3,$4,$5,$6,'LEASED',$7,nextval('workload_lease_id_seq'),'container-original',1,1,0)`,
		workloadID, requestID, insertOwner(t, ctx, pool), make([]byte, 32), []byte{1}, image, "provider-a"); err != nil {
		t.Fatal(err)
	}
	var leaseID int64
	if err := pool.QueryRow(ctx, `SELECT lease_id FROM workloads WHERE workload_id=$1`, workloadID).Scan(&leaseID); err != nil {
		t.Fatal(err)
	}
	item, err := repository.ClaimNext(ctx, "race-test-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if item.WorkloadID != workloadID {
		t.Fatalf("ClaimNext claimed %q, want %q", item.WorkloadID, workloadID)
	}
	// The test schema newCapacityTestPool pinned into the pool's
	// search_path: waitForEventLogInsertWriters filters the lock count to
	// it, so concurrent tests in other packages cannot interfere.
	var schema string
	if err := pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}

	// Step 1: the racing writer's uncommitted sequence-1 append.
	raceTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// On any early t.Fatal this unblocks the writer instead of hanging it;
	// a no-op once the race below has committed the racer.
	t.Cleanup(func() { _ = raceTx.Rollback(ctx) })
	if _, err := eventLogRepository.AppendControlPlaneSigned(ctx, raceTx, signer, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), "RACING_WRITER", nil, nil); err != nil {
		t.Fatal(err)
	}

	// Step 2: the writer under test, in the background.
	done := make(chan error, 1)
	go func() {
		done <- repository.MarkDeploying(ctx, item, uint64(leaseID))
	}()

	// Step 3: commit the racer only once the writer is provably inside its
	// INSERT (see waitForEventLogInsertWriters), so the loss of the race --
	// and the ErrConflict conversion -- is deterministic, not timing luck.
	waitForEventLogInsertWriters(t, ctx, pool, schema, 2, done)
	if err := raceTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	if err := <-done; err != workloadapi.ErrConflict {
		t.Fatalf("MarkDeploying under an append sequence conflict = %v, want ErrConflict", err)
	}

	// The conflicted writer's transaction rolled back as a unit: the
	// workload row never moved ...
	var state string
	var version int64
	if err := pool.QueryRow(ctx, `SELECT state, version FROM workloads WHERE workload_id=$1`, workloadID).Scan(&state, &version); err != nil {
		t.Fatal(err)
	}
	if state != "LEASED" || version != item.Version {
		t.Fatalf("row after the conflict = state %q version %d, want unchanged LEASED/version %d -- the conflicted transition must roll back", state, version, item.Version)
	}
	// ... and left no stray event: exactly the racer's one committed row.
	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	if len(entries) != 1 || entries[0].EventType != "RACING_WRITER" || entries[0].Sequence != 1 {
		t.Fatalf("event_log = %v, want exactly the racer's [RACING_WRITER @ sequence 1]", eventTypesOf(entries))
	}
}

// TestDualWriteReconcileFromStoppingStopsWithASnapshot is issue #226's test:
// the reconciler accepts STOPPING as a source for STOPPED (an Agent
// confirming a stop that was already requested), and the matrix had only
// exercised RUNNING and DEPLOYING sources. The applied transition appends
// STOPPED and ADR-039 §8's terminal SNAPSHOT in one transaction, anchored and
// chain-verified; a replay after the state moved appends nothing.
func TestDualWriteReconcileFromStoppingStopsWithASnapshot(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	blockHash := [32]byte{4, 4, 4, 4}
	workloadID, leaseID := seedAnchoredReconcilable(t, ctx, pool, "provider-a", "STOPPING")

	applied, err := repository.ReconcileFromAgent(ctx, workloadID, "provider-a", []string{"STOPPING"}, "STOPPED", "", "")
	if err != nil || !applied {
		t.Fatalf("reconcile STOPPING->STOPPED = (%v, %v), want (true, nil)", applied, err)
	}
	if applied, err := repository.ReconcileFromAgent(ctx, workloadID, "provider-a", []string{"STOPPING"}, "STOPPED", "", ""); err != nil || applied {
		t.Fatalf("replayed STOPPING->STOPPED = (%v, %v), want (false, nil)", applied, err)
	}

	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	requireEventTypes(t, eventTypesOf(entries), "STOPPED", "SNAPSHOT")
	if err := eventlog.VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain over the STOPPING->STOPPED transition: %v", err)
	}
	requireAnchored(t, entries, leaseID, blockHash)
	var snapshot struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(entries[1].Payload, &snapshot); err != nil {
		t.Fatalf("SNAPSHOT payload: %v", err)
	}
	if snapshot.State != "STOPPED" {
		t.Fatalf("SNAPSHOT state = %q, want STOPPED", snapshot.State)
	}
}

// TestDualWriteReconcileOfAPreLeaseWorkloadAnchorsNothing is issue #225's
// test: a workload whose lease has no finalized block hash yet (ADR-039 §5's
// pre-lease gap) reconciles to a RUNNING event with a nil chain anchor, and
// the chain still verifies over that event.
func TestDualWriteReconcileOfAPreLeaseWorkloadAnchorsNothing(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	// insertReconcilableWorkload leaves lease_block_hash NULL, unlike
	// seedAnchoredReconcilable, so the reconciler has no anchor to read back.
	workloadID := insertReconcilableWorkload(t, ctx, pool, "provider-a", "DEPLOYING")

	applied, err := repository.ReconcileFromAgent(ctx, workloadID, "provider-a", []string{"DEPLOYING"}, "RUNNING", "container-new", "")
	if err != nil || !applied {
		t.Fatalf("reconcile DEPLOYING->RUNNING on a pre-lease workload = (%v, %v), want (true, nil)", applied, err)
	}

	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	requireEventTypes(t, eventTypesOf(entries), "RUNNING")
	if entries[0].ChainAnchor != nil {
		t.Fatalf("pre-lease RUNNING ChainAnchor = %+v, want nil (no finalized lease block yet)", entries[0].ChainAnchor)
	}
	if err := eventlog.VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain over a pre-lease reconcile: %v", err)
	}
}

// #224: the RUNNING event's payload is the container id the row holds after
// the reconcile, not the id the caller passed. An empty received id keeps the
// stored one (COALESCE), so the payload must name that stored id.
func TestDualWriteRunningPayloadIsTheStoredContainerID(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	// insertReconcilableWorkload stores container_id 'container-original'.
	workloadID := insertReconcilableWorkload(t, ctx, pool, "provider-a", "DEPLOYING")
	applied, err := repository.ReconcileFromAgent(ctx, workloadID, "provider-a", []string{"DEPLOYING"}, "RUNNING", "", "")
	if err != nil || !applied {
		t.Fatalf("reconcile DEPLOYING->RUNNING with no container id = (%v, %v), want (true, nil)", applied, err)
	}

	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	requireEventTypes(t, eventTypesOf(entries), "RUNNING")
	if got := string(entries[0].Payload); got != "container-original" {
		t.Fatalf("RUNNING payload = %q, want the stored container id %q", got, "container-original")
	}
}
