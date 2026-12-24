package providerjoin

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/migrations"
)

// newProviderJoinTestPool isolates each test run into its own schema against OPENINFRA_TEST_DATABASE_URL.
func newProviderJoinTestPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	databaseURL := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := "providerjoin_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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

// seedRotatedProvider inserts a provider whose stored counter is rotations and whose key is in force.
func seedRotatedProvider(t *testing.T, ctx context.Context, pool *pgxpool.Pool, providerID string, rotations int64) {
	t.Helper()
	publicKey := sha256.Sum256([]byte(providerID))
	if _, err := pool.Exec(ctx, `
		INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at, key_rotations)
		VALUES ($1, $2, '1', '0.1.0', '\x00', 1, now(), $3)`,
		providerID, publicKey[:], rotations); err != nil {
		t.Fatal(err)
	}
}

func TestRenewCertificateRecordStoresTheAskingCounter(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	repository := NewPostgresRepository(pool)
	providerID := strings.Repeat("ab", 32)
	seedRotatedProvider(t, ctx, pool, providerID, 2)
	if err := repository.RecordCertificate(ctx, "serial-old", providerID, 2, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if err := repository.RenewCertificateRecord(ctx, providerID, "serial-old", "serial-new", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("renewal with the current counter: %v", err)
	}
	owner, rotations, found, err := repository.CertificateRecord(ctx, "serial-new")
	if err != nil || !found || owner != providerID || rotations != 2 {
		t.Fatalf("new serial = (%q, %d, %v, %v), want the provider with counter 2", owner, rotations, found, err)
	}
}

func TestRenewCertificateRecordRefusesAStaleCounter(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	repository := NewPostgresRepository(pool)
	providerID := strings.Repeat("ab", 32)
	seedRotatedProvider(t, ctx, pool, providerID, 3)
	if err := repository.RecordCertificate(ctx, "serial-old", providerID, 2, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	err := repository.RenewCertificateRecord(ctx, providerID, "serial-old", "serial-new", time.Now().Add(time.Hour))
	if !errors.Is(err, ErrCertificateStale) {
		t.Fatalf("renewal of a certificate issued before a rotation: err = %v, want ErrCertificateStale", err)
	}
	if _, _, found, _ := repository.CertificateRecord(ctx, "serial-new"); found {
		t.Fatal("a refused renewal must store no serial")
	}
}

func TestRenewCertificateRecordRefusesAnUnrecordedOrForeignSerial(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	repository := NewPostgresRepository(pool)
	providerID := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	seedRotatedProvider(t, ctx, pool, providerID, 0)
	seedRotatedProvider(t, ctx, pool, other, 0)
	if err := repository.RecordCertificate(ctx, "serial-of-other", other, 0, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if err := repository.RenewCertificateRecord(ctx, providerID, "serial-unknown", "serial-new", time.Now().Add(time.Hour)); !errors.Is(err, ErrCertificateNotRecorded) {
		t.Fatalf("unrecorded serial: err = %v, want ErrCertificateNotRecorded", err)
	}
	if err := repository.RenewCertificateRecord(ctx, providerID, "serial-of-other", "serial-new", time.Now().Add(time.Hour)); !errors.Is(err, ErrCertificateNotRecorded) {
		t.Fatalf("serial of another provider: err = %v, want ErrCertificateNotRecorded", err)
	}
}

func TestRecordCertificateRefusesADuplicateSerial(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	repository := NewPostgresRepository(pool)
	providerID := strings.Repeat("ab", 32)
	seedRotatedProvider(t, ctx, pool, providerID, 0)
	if err := repository.RecordCertificate(ctx, "serial-1", providerID, 0, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := repository.RecordCertificate(ctx, "serial-1", providerID, 0, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("a serial must be recorded once")
	}
}

// RA81: a row whose certificate has expired is pruned when a new certificate is recorded.
func TestRecordCertificatePrunesExpiredRows(t *testing.T) {
	ctx, pool := newProviderJoinTestPool(t)
	repository := NewPostgresRepository(pool)
	providerID := strings.Repeat("ab", 32)
	seedRotatedProvider(t, ctx, pool, providerID, 0)
	if err := repository.RecordCertificate(ctx, "serial-expired", providerID, 0, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := repository.RecordCertificate(ctx, "serial-current", providerID, 0, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, found, _ := repository.CertificateRecord(ctx, "serial-expired"); found {
		t.Fatal("an expired certificate's row must be pruned")
	}
	if _, _, found, _ := repository.CertificateRecord(ctx, "serial-current"); !found {
		t.Fatal("a current certificate's row must be kept")
	}
}
