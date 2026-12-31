package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/frontendrelease"
	"github.com/openinfra/network/internal/testsupport"
)

// rollbackEnv gives the command its own schema, through DATABASE_URL, and opens its repository.
func rollbackEnv(t *testing.T) (context.Context, *frontendrelease.PostgresRepository, *pgxpool.Pool) {
	t.Helper()
	base := testsupport.RequireDatabaseURL(t)
	ctx := context.Background()
	schema := "frontend_rb_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %q`, schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, fmt.Sprintf(`DROP SCHEMA %q CASCADE`, schema)) })
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	t.Setenv("DATABASE_URL", base+sep+"search_path="+schema)
	repository, closeFn, err := openRepository(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	pool, err := pgxpool.New(ctx, base+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return ctx, repository, pool
}

// publishSigned publishes one release, signed with keyPath, over a fresh CID.
func publishSigned(t *testing.T, ctx context.Context, repository *frontendrelease.PostgresRepository, keyPath string) frontendrelease.Release {
	t.Helper()
	priv, err := loadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := frontendrelease.BuildManifest("bafy-"+uuid.NewString(), []frontendrelease.ManifestFile{
		{Path: "index.html", SHA256: strings.Repeat("a", 64), Size: 10},
	}, "", nil, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signManifest(keyPath, priv, unsigned)
	if err != nil {
		t.Fatal(err)
	}
	release := frontendrelease.FromManifest(signed)
	if err := repository.Publish(ctx, release); err != nil {
		t.Fatal(err)
	}
	return release
}

func rollbackKey(t *testing.T) string {
	t.Helper()
	key := filepath.Join(t.TempDir(), "release.key")
	if err := run([]string{"keygen", "-out", key}); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return key
}

func TestRollbackPublishesTheTargetsContentAsANewRelease(t *testing.T) {
	ctx, repository, _ := rollbackEnv(t)
	key := rollbackKey(t)
	older := publishSigned(t, ctx, repository, key)
	newer := publishSigned(t, ctx, repository, key)
	// A release id carries the release time to the second; wait for the next second so the
	// rollback's new release cannot share an id with the releases published above.
	time.Sleep(1100 * time.Millisecond)
	if err := runRollback(ctx, []string{"-release-id", older.ReleaseID, "-key", key}); err != nil {
		t.Fatalf("rollback to a verifying, unrevoked release was refused: %v", err)
	}
	latest, err := repository.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if latest.CID != older.CID {
		t.Fatalf("live CID = %s, want the target's %s", latest.CID, older.CID)
	}
	if latest.ReleaseID == older.ReleaseID || latest.ReleaseID == newer.ReleaseID {
		t.Fatalf("rollback reused an existing release id %s instead of signing a new release", latest.ReleaseID)
	}
}

func TestRollbackRefusesARevokedRelease(t *testing.T) {
	ctx, repository, _ := rollbackEnv(t)
	key := rollbackKey(t)
	target := publishSigned(t, ctx, repository, key)
	publishSigned(t, ctx, repository, key)
	if err := repository.Revoke(ctx, target.ReleaseID, "test"); err != nil {
		t.Fatal(err)
	}
	err := runRollback(ctx, []string{"-release-id", target.ReleaseID, "-key", key})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("rollback to a revoked release: err = %v, want a refusal naming the revocation", err)
	}
}

func TestRollbackRefusesAReleaseThatDoesNotVerifyUnderThisKey(t *testing.T) {
	ctx, repository, _ := rollbackEnv(t)
	signingKey := rollbackKey(t)
	otherKey := rollbackKey(t)
	target := publishSigned(t, ctx, repository, signingKey)
	err := runRollback(ctx, []string{"-release-id", target.ReleaseID, "-key", otherKey})
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("rollback under another key: err = %v, want a refusal that the release does not verify", err)
	}
}

func TestRollbackRefusesARowWhoseCIDDiffersFromItsManifest(t *testing.T) {
	ctx, repository, pool := rollbackEnv(t)
	key := rollbackKey(t)
	target := publishSigned(t, ctx, repository, key)
	if _, err := pool.Exec(ctx, `UPDATE frontend_releases SET cid = $2 WHERE release_id = $1`, target.ReleaseID, "bafy-tampered-row"); err != nil {
		t.Fatal(err)
	}
	err := runRollback(ctx, []string{"-release-id", target.ReleaseID, "-key", key})
	if err == nil || !strings.Contains(err.Error(), "different CIDs") {
		t.Fatalf("rollback to a row whose CID disagrees with its manifest: err = %v, want a refusal", err)
	}
}
