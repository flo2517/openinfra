package migrations_test

import (
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/openinfra/network/migrations"
)

// TestAnExistingCertificateTableGetsItsExpiry is the guard for a database that
// already stands at main's 000045: its provider_certificates table has records
// and no expires_at. Apply must take 000046 and leave the table readable and
// writable with the column.
func TestAnExistingCertificateTableGetsItsExpiry(t *testing.T) {
	ctx, pool := newScratchSchema(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	// Bring the schema to main's 000045, file by file and with its ledger rows.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") && entry.Name() < "000046_" {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		sql, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name); err != nil {
			t.Fatal(err)
		}
	}
	// A record made before the column existed.
	if _, err := pool.Exec(ctx, `INSERT INTO provider_certificates (serial, provider_id, rotations, issued_at) VALUES ('before-046', 'provider', 0, now() - interval '1 hour')`); err != nil {
		t.Fatal(err)
	}

	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatalf("Apply on main's schema: %v", err)
	}

	// The record gets the expiry of a leaf issued at its issue: 24 hours.
	var lifetime int64
	if err := pool.QueryRow(ctx, `SELECT extract(epoch FROM expires_at - issued_at)::bigint FROM provider_certificates WHERE serial = 'before-046'`).Scan(&lifetime); err != nil {
		t.Fatal(err)
	}
	if lifetime != 24*3600 {
		t.Fatalf("expires_at of an existing record is %d seconds after its issue, want 86400", lifetime)
	}

	var nullable string
	if err := pool.QueryRow(ctx, `SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'provider_certificates' AND column_name = 'expires_at'`).Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "NO" {
		t.Fatalf("expires_at is_nullable = %q, want NO", nullable)
	}

	// New records are written with the column.
	if _, err := pool.Exec(ctx, `INSERT INTO provider_certificates (serial, provider_id, rotations, expires_at) VALUES ('after-046', 'provider', 0, now() + interval '1 day')`); err != nil {
		t.Fatalf("writing a record with expires_at: %v", err)
	}
}
