package providerjoin

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

// insertNeverActive stores providers that have joined and never been active, numbered from one.
func insertNeverActive(t *testing.T, pool *pgxpool.Pool, from, to int, status sharedv1.NodeStatus) {
	t.Helper()
	ctx := t.Context()
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at)
		SELECT 'never-' || g, decode(lpad(to_hex(g), 64, '0'), 'hex'), 'v', 'v', decode('00', 'hex'), $3, now()
		FROM generate_series($1::int, $2::int) AS g`, from, to, int16(status)); err != nil {
		t.Fatal(err)
	}
}

// reserveIn runs the cap in a transaction of its own and rolls it back, so it changes nothing.
func reserveIn(t *testing.T, pool *pgxpool.Pool) error {
	t.Helper()
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	return reserveNeverActiveSlot(t.Context(), tx)
}

// The providers that have never been active are capped: a new join is refused at the cap, a provider
// that activates frees its place, and a revoked provider takes none.
func TestNeverActiveProvidersAreCappedAndAnActivationFreesAPlace(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	insertNeverActive(t, pool, 1, MaxNeverActiveProviders, sharedv1.NodeStatus_NODE_STATUS_PENDING)
	if err := reserveIn(t, pool); !errors.Is(err, ErrTooManyNeverActive) {
		t.Fatalf("a join at the cap was not refused: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE providers SET status = $2, activated_at = now() WHERE provider_id = $1`,
		"never-1", int16(sharedv1.NodeStatus_NODE_STATUS_ACTIVE)); err != nil {
		t.Fatal(err)
	}
	if err := reserveIn(t, pool); err != nil {
		t.Fatalf("a join after one provider activated was refused: %v", err)
	}
	insertNeverActive(t, pool, MaxNeverActiveProviders+1, MaxNeverActiveProviders+1, sharedv1.NodeStatus_NODE_STATUS_REVOKED)
	if err := reserveIn(t, pool); err != nil {
		t.Fatalf("a revoked provider took a place: %v", err)
	}
}

// A never-active provider older than a day is removed with its outbox row. A recent one stays, and so does an
// old one with a finalized chain registration.
func TestANeverActiveProviderOlderThanADayIsRemovedWithItsOutboxRow(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	insertNeverActive(t, pool, 1, 3, sharedv1.NodeStatus_NODE_STATUS_PENDING)
	now := time.Now()
	if _, err := pool.Exec(ctx, `UPDATE providers SET registered_at = $1 WHERE provider_id IN ('never-1', 'never-3')`,
		now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE providers SET registered_at = $1 WHERE provider_id = 'never-2'`,
		now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO provider_chain_registrations (provider_id, state, finalized_at) VALUES
		('never-1', 'READY', NULL), ('never-3', 'FINALIZED', now())`); err != nil {
		t.Fatal(err)
	}
	n, err := NewPostgresRepository(pool).PruneNeverActive(ctx, now, 24*time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("removed %d (%v), want one", n, err)
	}
	var left, outbox int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM providers WHERE provider_id IN ('never-1', 'never-2', 'never-3')`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM provider_chain_registrations WHERE provider_id = 'never-1'`).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if left != 2 || outbox != 0 {
		t.Fatalf("%d providers left (want 2: the recent one and the finalized one), %d outbox rows for the removed one", left, outbox)
	}
}
