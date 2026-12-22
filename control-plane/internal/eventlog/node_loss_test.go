package eventlog_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/eventlog"
)

// Issue #33, ADR-039 "Tests required" 3 (node loss, no torn write): an append
// that never commits leaves no partial entry behind, and the chain resumes from
// the last committed entry once the node is back.
func TestAnUncommittedAppendLeavesNoTornEntryAfterANodeLoss(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	signer := newTestSigner(t)
	subjectID := []byte(uuid.NewString())

	first := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, subjectID, 1, eventlog.ZeroHash, "SCHEDULING", nil, nil)
	mustAppendProviderSigned(t, ctx, pool, repository, signer, first)

	second := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, subjectID, 2, first.EventID, "LEASE_PENDING", nil, nil)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var backendPID int
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&backendPID); err != nil {
		t.Fatal(err)
	}
	if err := repository.AppendProviderSigned(ctx, tx, second, signer.PublicKey()); err != nil {
		t.Fatalf("the append inside the open transaction must succeed before the loss: %v", err)
	}
	// The node dies before the commit: the database backend is killed while
	// the transaction is open. Postgres rolls the transaction back.
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, backendPID); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback(ctx)

	latest, found, err := repository.LatestEntry(ctx, eventlog.SubjectWorkloadLifecycle, subjectID)
	if err != nil || !found {
		t.Fatalf("after the loss the chain must still be readable: found=%v err=%v", found, err)
	}
	if latest.Sequence != 1 || latest.EventID != first.EventID {
		t.Fatalf("after the loss the head must be the last committed entry (seq 1), got seq %d", latest.Sequence)
	}

	// The chain resumes from the committed head with no gap.
	mustAppendProviderSigned(t, ctx, pool, repository, signer, second)
	resumed, _, err := repository.LatestEntry(ctx, eventlog.SubjectWorkloadLifecycle, subjectID)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.Sequence != 2 || resumed.EventID != second.EventID {
		t.Fatalf("the resumed chain must end at seq 2, got seq %d", resumed.Sequence)
	}
}
