package migrations_test

// Package migrations_test, not migrations, so this only ever exercises
// Apply() the same way every real caller does (cmd/controlplane,
// cmd/controlplane-admin) -- through the public API, against a real
// Postgres schema, never a package-internal shortcut.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/migrations"
)

// newScratchSchema isolates this test into its own schema against
// OPENINFRA_TEST_DATABASE_URL, the same convention every other Postgres
// integration test in this module uses (see e.g.
// internal/walletlogin/postgres_test.go's newTestPool) -- except this one
// deliberately does *not* call migrations.Apply for its caller, since
// applying it (repeatedly, and observing the ledger) is exactly what is
// under test here.
func newScratchSchema(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	databaseURL := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "migrations_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	return ctx, pool
}

// TestApplyIsIdempotent is issue #17's database-migration acceptance
// criterion at unit scope: every embedded .sql file must be safe to
// re-run against a schema that already has it applied. Apply() achieves
// this with a schema_migrations ledger (skip a name once its row exists)
// -- this test is the guard that a future migration author does not
// accidentally break that ledger, or write DDL that isn't itself
// re-run-safe (every statement in migrations/*.sql already uses IF NOT
// EXISTS / IF EXISTS for exactly this reason -- see e.g.
// 000006_workload_stop.sql's DROP CONSTRAINT IF EXISTS + re-ADD pattern).
//
// The rollback half of the acceptance criterion (documented, reversible
// DDL per migration) is exercised separately against a real Compose
// Postgres in tests/e2e/suites/30-migrations-rollback.sh, which actually
// runs ROLLBACK.md's SQL and checks the schema returns to its prior
// shape -- a scratch-schema unit test has no "prior shape" to return to.
func TestApplyIsIdempotent(t *testing.T) {
	ctx, pool := newScratchSchema(t)

	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatalf("first Apply(): %v", err)
	}
	var firstCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&firstCount); err != nil {
		t.Fatalf("count schema_migrations after first Apply(): %v", err)
	}
	if firstCount == 0 {
		t.Fatal("first Apply() recorded zero migrations -- migrations/*.sql is unexpectedly empty")
	}

	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatalf("second Apply() against an already-migrated schema: %v", err)
	}
	var secondCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&secondCount); err != nil {
		t.Fatalf("count schema_migrations after second Apply(): %v", err)
	}
	if secondCount != firstCount {
		t.Fatalf("second Apply() changed the migration ledger: %d rows -> %d rows (want unchanged)", firstCount, secondCount)
	}

	// A third Apply(), from a brand new pool/connection against the same
	// schema, rules out any per-connection state (e.g. a prepared
	// statement cache) masking a real non-idempotence.
	freshPool, dialErr := pgxpool.NewWithConfig(ctx, pool.Config())
	if dialErr != nil {
		t.Fatalf("open a second pool against the same schema: %v", dialErr)
	}
	defer freshPool.Close()
	if err := migrations.Apply(ctx, freshPool); err != nil {
		t.Fatalf("third Apply() from a fresh connection pool: %v", err)
	}
}

// Migration 000033 drops the settlement queue only when every row is an
// unsubmitted copy of its evidence and invoice line.
func TestDropEscrowSettlementsKeepsAnythingNotDerived(t *testing.T) {
	const migration = "000033_drop_escrow_settlements.sql"
	rollback, err := os.ReadFile("ROLLBACK.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(rollback), "## "+migration+"\n```sql\n")
	recreate, _, found := strings.Cut(section, "```")
	if !found {
		t.Fatalf("ROLLBACK.md has no SQL for %s", migration)
	}

	for name, tc := range map[string]struct {
		change  string
		dropped bool
	}{
		"no row":                {`DELETE FROM escrow_settlements`, true},
		"copies only":           {`SELECT 1`, true},
		"claimed once":          {`UPDATE escrow_settlements SET attempts = 1 WHERE sequence = 2`, false},
		"finalized":             {`UPDATE escrow_settlements SET status = 'finalized' WHERE sequence = 2`, false},
		"submitted":             {`UPDATE escrow_settlements SET tx_hash = '\x01' WHERE sequence = 2`, false},
		"other charge":          {`UPDATE escrow_settlements SET charge_total = 8 WHERE sequence = 2`, false},
		"other lease":           {`UPDATE escrow_settlements SET lease_id = 43 WHERE sequence = 2`, false},
		"other kind":            {`UPDATE escrow_settlements SET kind = 'stream' WHERE sequence = 2`, false},
		"evidence missing":      {`DELETE FROM metering_evidence WHERE sequence = 2`, false},
		"invoice line missing":  {`DELETE FROM invoice_lines WHERE total_amount = 2`, false},
		"adjusted invoice line": {`UPDATE invoice_lines SET supersedes_invoice_line_id = invoice_line_id WHERE total_amount = 2`, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, pool := newScratchSchema(t)
			if err := migrations.Apply(ctx, pool); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			// The rows' own foreign keys (provider, workload) do not matter here.
			for _, statement := range []string{
				recreate,
				`DELETE FROM schema_migrations WHERE name = '` + migration + `'`,
				`SET LOCAL session_replication_role = replica`,
				`INSERT INTO metering_evidence (evidence_id, provider_id, workload_id, lease_id, sequence,
					period_start, period_end, metering_schema_version, cpu_core_seconds, ram_mb_seconds,
					storage_gb_seconds, network_egress_mb, network_ingress_mb, gpu_seconds, evidence_hash,
					signature, final_statement)
				 SELECT gen_random_uuid(), 'p', gen_random_uuid(), 42, n, 'epoch', 'epoch', 1, 0, 0, 0, 0, 0, 0,
					decode(repeat('00', 32), 'hex'), decode(repeat('00', 64), 'hex'), n = 2
				 FROM generate_series(1, 2) n`,
				`INSERT INTO invoice_lines (invoice_line_id, evidence_id, provider_id, workload_id, lease_id,
					price_version, cpu_amount, ram_amount, storage_amount, network_amount, total_amount, evidence_hash)
				 SELECT gen_random_uuid(), evidence_id, provider_id, workload_id, lease_id, 1, 0, 0, 0, 0, sequence, evidence_hash
				 FROM metering_evidence`,
				`INSERT INTO escrow_settlements (settlement_id, lease_id, sequence, evidence_id, kind,
					period_start, period_end, charge_total)
				 SELECT gen_random_uuid(), lease_id, sequence, evidence_id,
					CASE WHEN final_statement THEN 'terminal' ELSE 'stream' END, period_start, period_end, sequence
				 FROM metering_evidence`,
				tc.change,
			} {
				if _, err := tx.Exec(ctx, statement); err != nil {
					t.Fatalf("%s: %v", statement, err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}

			err = migrations.Apply(ctx, pool)
			if tc.dropped != (err == nil) {
				t.Fatalf("Apply() = %v, want dropped = %t", err, tc.dropped)
			}
			if err != nil && !strings.Contains(err.Error(), "holds 1 row(s)") {
				t.Fatalf("Apply() failed for another reason: %v", err)
			}
			var dropped bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass('escrow_settlements') IS NULL`).Scan(&dropped); err != nil {
				t.Fatal(err)
			}
			if dropped != tc.dropped {
				t.Fatalf("table dropped = %t, want %t", dropped, tc.dropped)
			}
		})
	}
}
