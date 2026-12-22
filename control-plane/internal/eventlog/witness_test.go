package eventlog_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openinfra/network/internal/eventlog"
)

// appendWitnessEvent appends one Control Plane-signed event and returns its id.
func appendWitnessEvent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repository *eventlog.PostgresRepository, signer eventlog.Signer, subjectID []byte, eventType string) [32]byte {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	entry, err := repository.AppendControlPlaneSigned(ctx, tx, signer, eventlog.SubjectWorkloadLifecycle, subjectID, eventType, []byte(`{}`), nil)
	if err != nil {
		t.Fatalf("append %s: %v", eventType, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return entry.EventID
}

func witnessRowCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRecordWitnessAckRefusesTheControlPlaneKey(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	controlPlane := newTestSigner(t)
	repository.SetControlPlaneKey(controlPlane.PublicKey())
	eventID := appendWitnessEvent(t, ctx, pool, repository, controlPlane, []byte(uuid.NewString()), "CREATED")

	err := repository.RecordWitnessAck(ctx, eventID, controlPlane.PublicKey())
	if !errors.Is(err, eventlog.ErrControlPlaneWitness) {
		t.Fatalf("ack from the Control Plane's own key: err = %v, want ErrControlPlaneWitness", err)
	}
	if n := witnessRowCount(t, ctx, pool, `SELECT count(*) FROM event_log_witness_acks`); n != 0 {
		t.Fatalf("the refused ack was stored (%d rows)", n)
	}
}

func TestRecordWitnessAckAcceptsAnExternalWitness(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	controlPlane := newTestSigner(t)
	repository.SetControlPlaneKey(controlPlane.PublicKey())
	eventID := appendWitnessEvent(t, ctx, pool, repository, controlPlane, []byte(uuid.NewString()), "CREATED")

	witness := newTestSigner(t)
	if err := repository.RecordWitnessAck(ctx, eventID, witness.PublicKey()); err != nil {
		t.Fatalf("ack from an external witness: %v", err)
	}
	if n := witnessRowCount(t, ctx, pool, `SELECT count(*) FROM event_log_witness_acks`); n != 1 {
		t.Fatalf("external ack rows = %d, want 1", n)
	}
}

func TestWitnessAcksFailClosedWithoutTheControlPlaneKey(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	controlPlane := newTestSigner(t)
	eventID := appendWitnessEvent(t, ctx, pool, repository, controlPlane, []byte(uuid.NewString()), "CREATED")

	if err := repository.RecordWitnessAck(ctx, eventID, newTestSigner(t).PublicKey()); !errors.Is(err, eventlog.ErrControlPlaneKeyUnset) {
		t.Fatalf("RecordWitnessAck without the key: err = %v, want ErrControlPlaneKeyUnset", err)
	}
	if _, err := repository.Prune(ctx, eventlog.SubjectWorkloadLifecycle, []byte("x"), 0); !errors.Is(err, eventlog.ErrControlPlaneKeyUnset) {
		t.Fatalf("Prune without the key: err = %v, want ErrControlPlaneKeyUnset", err)
	}
}

// A snapshot witnessed only by the Control Plane's own key must not gate pruning.
// The ack row is written directly, because the API now refuses it.
func TestPruneIgnoresAControlPlaneAckAndRequiresAnExternalOne(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	controlPlane := newTestSigner(t)
	repository.SetControlPlaneKey(controlPlane.PublicKey())
	subjectID := []byte(uuid.NewString())
	appendWitnessEvent(t, ctx, pool, repository, controlPlane, subjectID, "CREATED")
	appendWitnessEvent(t, ctx, pool, repository, controlPlane, subjectID, "RUNNING")
	snapshotID := appendWitnessEvent(t, ctx, pool, repository, controlPlane, subjectID, "SNAPSHOT")

	cpKey := controlPlane.PublicKey()
	if _, err := pool.Exec(ctx, `INSERT INTO event_log_witness_acks (event_id, witness_public_key) VALUES ($1,$2)`,
		snapshotID[:], cpKey[:]); err != nil {
		t.Fatal(err)
	}
	pruned, err := repository.Prune(ctx, eventlog.SubjectWorkloadLifecycle, subjectID, 0)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if pruned != 0 {
		t.Fatalf("a Control Plane-only ack pruned %d rows, want 0", pruned)
	}

	if err := repository.RecordWitnessAck(ctx, snapshotID, newTestSigner(t).PublicKey()); err != nil {
		t.Fatalf("external ack: %v", err)
	}
	pruned, err = repository.Prune(ctx, eventlog.SubjectWorkloadLifecycle, subjectID, 0)
	if err != nil {
		t.Fatalf("Prune after an external ack: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned %d rows, want the 2 events before the snapshot", pruned)
	}
}

// An ack on an event that pruning removes is dropped in the same transaction, so
// the FK from event_log_witness_acks does not fail the prune.
func TestPruneDropsAcksOfThePrunedEvents(t *testing.T) {
	ctx, pool := newEventLogTestPool(t)
	repository := eventlog.NewPostgresRepository(pool)
	controlPlane := newTestSigner(t)
	repository.SetControlPlaneKey(controlPlane.PublicKey())
	subjectID := []byte(uuid.NewString())
	early := appendWitnessEvent(t, ctx, pool, repository, controlPlane, subjectID, "CREATED")
	snapshotID := appendWitnessEvent(t, ctx, pool, repository, controlPlane, subjectID, "SNAPSHOT")

	witness := newTestSigner(t).PublicKey()
	if err := repository.RecordWitnessAck(ctx, early, witness); err != nil {
		t.Fatal(err)
	}
	if err := repository.RecordWitnessAck(ctx, snapshotID, witness); err != nil {
		t.Fatal(err)
	}
	pruned, err := repository.Prune(ctx, eventlog.SubjectWorkloadLifecycle, subjectID, 0)
	if err != nil {
		t.Fatalf("Prune with an ack on a pruned event: %v", err)
	}
	if pruned != 1 {
		t.Fatalf("pruned %d rows, want 1", pruned)
	}
	if n := witnessRowCount(t, ctx, pool, `SELECT count(*) FROM event_log_witness_acks WHERE event_id = $1`, early[:]); n != 0 {
		t.Fatalf("the ack on the pruned event survived (%d rows)", n)
	}
	if n := witnessRowCount(t, ctx, pool, `SELECT count(*) FROM event_log_witness_acks WHERE event_id = $1`, snapshotID[:]); n != 1 {
		t.Fatalf("the snapshot's ack was removed (%d rows)", n)
	}
}
