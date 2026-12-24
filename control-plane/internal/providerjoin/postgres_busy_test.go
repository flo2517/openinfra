package providerjoin_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/openinfra/network/internal/providerjoin"
)

// NL7 against the real table: a busy refusal schedules the next attempt, keeps
// attempt_count, and keeps the registration out of FAILED.
func TestBusyRecordKeepsTheAttemptCount(t *testing.T) {
	ctx, pool := newTestPool(t)
	repo := providerjoin.NewPostgresRepository(pool)
	service := providerjoin.NewService(repo, noHeartbeats{}, &countingRegistrar{})

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := join(t, ctx, service, edKey, nil, nil, false)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE provider_chain_registrations SET state = 'READY', next_attempt_at = NULL, attempt_count = 4 WHERE provider_id = $1`, joined.ProviderId); err != nil {
		t.Fatal(err)
	}
	next := time.Now().UTC().Add(time.Minute)
	if err := repo.RecordChainRegistrationBusy(ctx, joined.ProviderId, busyError{}, next); err != nil {
		t.Fatalf("record busy: %v", err)
	}
	var state string
	var attempts int
	var nextAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT state, attempt_count, next_attempt_at FROM provider_chain_registrations WHERE provider_id = $1`, joined.ProviderId).Scan(&state, &attempts, &nextAt); err != nil {
		t.Fatal(err)
	}
	if state != "RETRY" || attempts != 4 || nextAt == nil {
		t.Fatalf("after busy: state %q, attempt_count %d, next_attempt_at %v; want RETRY, 4 and a time", state, attempts, nextAt)
	}
}

type busyError struct{}

func (busyError) Error() string { return "registrar busy" }
