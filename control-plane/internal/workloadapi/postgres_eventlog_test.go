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
