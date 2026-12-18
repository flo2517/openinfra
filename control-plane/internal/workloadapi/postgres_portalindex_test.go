package workloadapi_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/portalindex"
	"github.com/openinfra/network/internal/workloadapi"
)

// TestPortalIndexRebuildsTheWorkloadStateFromTheLogAlone is ADR-043 K9's
// database-rebuild acceptance test, in the form this repository can
// exercise today:
//
//  1. Drive one workload through the full dual-written lifecycle, so the
//     workloads row (the Control Plane's index) and the signed event log
//     are both populated by the real transition code.
//  2. Capture the state the index holds, and the view portalindex derives
//     from the verified log.
//  3. Delete the workloads row, simulating a lost index.
//  4. Re-derive the view from the log alone and require it to match step 2
//     exactly.
//
// Scope stated honestly: step 4 proves the log is sufficient to determine
// the state the index held. It does not write the row back. Rebuilding a
// workloads row needs the tenant's request, which the event log
// deliberately does not carry (see workloadSnapshot's doc comment), so a
// Portal rebuild must also fetch the request from the tenant or a
// content-addressed store. That is follow-up work for K9.
func TestPortalIndexRebuildsTheWorkloadStateFromTheLogAlone(t *testing.T) {
	ctx, pool := newCapacityTestPool(t)
	signer := newEventlogFakeSigner(t)
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(eventLogRepository, signer)

	ownerID := insertOwner(t, ctx, pool)
	insertProvider(t, ctx, pool, "provider-a")
	workloadID := uuid.NewString()
	image := "example.invalid/image@sha256:" + strings.Repeat("b", 64)
	if _, err := pool.Exec(ctx, `
		INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                        reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
		VALUES ($1,$2,$3,$4,$5,$6,'REQUESTED',$7,$8,$9)`,
		workloadID, uuid.NewString(), ownerID, make([]byte, 32), []byte{1}, image, 1000, 512, 10); err != nil {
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
	if err := repository.MarkLeased(ctx, item, leaseID, [32]byte{9, 9, 9, 9}); err != nil {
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

	// Step 2: the index's view, and the view derived from the verified log.
	indexed, err := repository.Get(ctx, workloadID, ownerID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	entries := readEntries(t, ctx, eventLogRepository, workloadID)
	trusted := [][32]byte{signer.PublicKey()}
	fromLog, err := portalindex.Project(entries, trusted)
	if err != nil {
		t.Fatalf("portalindex.Project: %v", err)
	}
	requireViewMatchesIndex(t, fromLog, indexed)
	if fromLog.LeaseID != leaseID {
		t.Fatalf("lease id from log = %d, want %d", fromLog.LeaseID, leaseID)
	}

	// Step 3: lose the index.
	if _, err := pool.Exec(ctx, `DELETE FROM workloads WHERE workload_id=$1`, workloadID); err != nil {
		t.Fatalf("delete index row: %v", err)
	}
	if _, err := repository.Get(ctx, workloadID, ownerID); err == nil {
		t.Fatal("index row still present after delete")
	}

	// Step 4: the log alone reproduces the same state, byte for byte in
	// the fingerprint, and a second independent observer agrees too.
	entriesAfterLoss := readEntries(t, ctx, eventLogRepository, workloadID)
	rebuilt, err := portalindex.Project(entriesAfterLoss, trusted)
	if err != nil {
		t.Fatalf("portalindex.Project after index loss: %v", err)
	}
	if rebuilt.Fingerprint() != fromLog.Fingerprint() {
		t.Fatalf("rebuilt view differs:\nbefore: %s\nafter:  %s", fromLog.Fingerprint(), rebuilt.Fingerprint())
	}
	second, err := portalindex.Project(entriesAfterLoss, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if second.Fingerprint() != rebuilt.Fingerprint() {
		t.Fatal("two observers of the same log disagree")
	}
}

// requireViewMatchesIndex compares the state fields the event log records.
// Fields the log does not carry (owner, image, reserved resources) are not
// compared, by design.
func requireViewMatchesIndex(t *testing.T, view portalindex.View, indexed workloadapi.Workload) {
	t.Helper()
	if view.State != indexed.State {
		t.Errorf("state: log %q, index %q", view.State, indexed.State)
	}
	if view.ProviderID != indexed.ProviderID {
		t.Errorf("provider: log %q, index %q", view.ProviderID, indexed.ProviderID)
	}
	if view.ContainerID != indexed.ContainerID {
		t.Errorf("container: log %q, index %q", view.ContainerID, indexed.ContainerID)
	}
	if view.ErrorCode != indexed.ErrorCode {
		t.Errorf("error code: log %q, index %q", view.ErrorCode, indexed.ErrorCode)
	}
	wantLease := uint64(0)
	if indexed.LeaseID != "" {
		parsed, err := strconv.ParseUint(indexed.LeaseID, 10, 64)
		if err != nil {
			t.Fatalf("index lease id %q: %v", indexed.LeaseID, err)
		}
		wantLease = parsed
	}
	if view.LeaseID != wantLease {
		t.Errorf("lease: log %d, index %d", view.LeaseID, wantLease)
	}
}
